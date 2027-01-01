#!/usr/bin/env python3
"""The summary of a run of ci.yml, as Markdown for the `all green` job.

    ci_summary.py <jobs.json> >> "$GITHUB_STEP_SUMMARY"

<jobs.json> is the run's jobs as the REST API gives them, one job per line
(`gh api --paginate ... --jq '.jobs[]'`). The verdict comes first, then what
failed, then one line per part, and the figures last, folded: no table wider
than three columns, so that it reads on a phone.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

SELF = "all green"


def when(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def seconds(job: dict) -> float:
    if not job.get("started_at") or not job.get("completed_at"):
        return 0.0
    return max(0.0, (when(job["completed_at"]) - when(job["started_at"])).total_seconds())


def span(value: float) -> str:
    minutes, rest = divmod(round(value), 60)
    return f"{minutes} min {rest:02d} s" if minutes else f"{rest} s"


def part(job: dict) -> str:
    """The library of a called workflow's job ("cpp / linux (fuzz)"), or the repository's own checks."""
    name = job["name"]
    return name.split(" / ", 1)[0] if " / " in name else "repository"


def linked(job: dict) -> str:
    url = job.get("html_url")
    return f"[{job['name']}]({url})" if url else job["name"]


def failure(job: dict) -> str:
    steps = [step["name"] for step in job.get("steps") or [] if step.get("conclusion") == "failure"]
    return f"- {linked(job)}" + (f": `{steps[0]}`" if steps else f": {job['conclusion']}")


def summary(jobs: list[dict], needs: dict) -> str:
    ran = [job for job in jobs if job["name"] != SELF and job.get("conclusion") not in (None, "skipped")]
    broken = [job for job in ran if job["conclusion"] not in ("success", "neutral")]
    # `needs` is what the branch protection's check weighs: a job that may fail
    # (continue-on-error) leaves its part's result a success
    failed_parts = {name for name, need in needs.items() if need.get("result") not in ("success", "skipped")}
    required = [job for job in broken if (part(job) if " / " in job["name"] else job["name"]) in failed_parts]
    allowed = [job for job in broken if job not in required]
    starts = [when(job["started_at"]) for job in ran if job.get("started_at")]
    ends = [when(job["completed_at"]) for job in ran if job.get("completed_at")]
    wall = span((max(ends) - min(starts)).total_seconds()) if starts and ends else "?"

    if failed_parts:
        count = len(required) or len(failed_parts)
        out = [f"## ❌ CI failed: {count} {'check' if count == 1 else 'checks'} · {wall}", ""]
        out += [failure(job) for job in required] or [f"- {name}" for name in sorted(failed_parts)]
    else:
        out = [f"## ✅ CI passed · {len(ran)} jobs · {wall}"]
    if allowed:
        out += ["", "⚠️ Failed, but not required:", ""] + [failure(job) for job in allowed]

    parts: dict[str, list[dict]] = {}
    for job in ran:
        parts.setdefault(part(job), []).append(job)
    out += ["", "| Part | Jobs | Longest |", "|---|--:|--:|"]
    for name, group in sorted(parts.items(), key=lambda item: -max(map(seconds, item[1]))):
        mark = "❌" if name in failed_parts else "⚠️" if any(job in allowed for job in group) else "✅"
        out.append(f"| {mark} {name} | {len(group)} | {span(max(map(seconds, group)))} |")
    skipped = sorted(name for name, need in needs.items() if need.get("result") == "skipped")
    if skipped:
        out += ["", f"⏭️ Nothing changed for: {', '.join(skipped)}."]

    out += ["", "<details><summary>The ten longest jobs</summary>", "", "| Job | Time |", "|---|--:|"]
    out += [f"| {linked(job)} | {span(seconds(job))} |" for job in sorted(ran, key=seconds, reverse=True)[:10]]
    out += ["", f"{span(sum(map(seconds, ran)))} of machine time in all.", "", "</details>"]
    return "\n".join(out) + "\n"


def main(argv: list[str], needs: str) -> int:
    lines = Path(argv[1]).read_text(encoding="utf-8").splitlines()
    sys.stdout.write(summary([json.loads(line) for line in lines if line.strip()], json.loads(needs or "{}")))
    return 0


if __name__ == "__main__":
    import os

    raise SystemExit(main(sys.argv, os.environ.get("NEEDS", "")))
