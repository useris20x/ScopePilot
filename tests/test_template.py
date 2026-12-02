import json
import subprocess

import pytest

from scopepilot import template
from scopepilot.errors import Conflict


def test_materialize_scaffolds_git_sot(tmp_path):
    digest, sha = template.materialize(tmp_path / "sot", "demo-x")
    assert json.loads(
        (tmp_path / "sot" / "project.json").read_text())["project_id"] == "demo-x"
    for p in ("docs/KICKOFF.md", "docs/SOURCES_OF_TRUTH.md",
              "plan/IMPLEMENTATION_PLAN.md", "checks/CHECK_REGISTER.md"):
        assert (tmp_path / "sot" / p).exists(), p
    head = subprocess.run(["git", "-C", str(tmp_path / "sot"),
                           "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    assert head == sha
    assert len(digest) == 64
    status = subprocess.run(["git", "-C", str(tmp_path / "sot"),
                             "status", "--porcelain"],
                            capture_output=True, text=True).stdout
    assert status == ""  # everything committed at bootstrap


def test_materialize_refuses_existing(tmp_path):
    (tmp_path / "sot").mkdir()
    with pytest.raises(Conflict):
        template.materialize(tmp_path / "sot", "demo-x")


def test_project_create_records_template(tmp_path, capsys):
    from scopepilot.cli import main
    from scopepilot.db import connect

    d = str(tmp_path / "data")
    assert main(["--data-dir", d, "project", "create", "--id", "tpl-p",
                 "--owner", "o", "--goal-rev", "G1"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["sot"].endswith("sot/tpl-p")
    assert len(out["template_digest"]) == 64
    conn = connect(d)
    row = dict(conn.execute(
        "SELECT sot_path, template_digest, sot_base_sha, policy FROM projects"
        " WHERE project_id='tpl-p'").fetchone())
    assert row["sot_path"] == out["sot"]
    assert row["template_digest"] == out["template_digest"]
    assert row["sot_base_sha"] == out["sot_base_sha"]
    assert json.loads(row["policy"]) == {"mode": "shadow"}
