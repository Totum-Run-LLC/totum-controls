from __future__ import annotations

import json
import subprocess
import sys

from totum_controls import demo


def test_demo_main_returns_zero(capsys):
    assert demo.main() == 0
    out = capsys.readouterr().out
    json_part = out.split("\nSummary\n")[0]
    report = json.loads(json_part)
    steps = report["seal"]["steps"]
    assert steps["tampered_payload"] == {
        "allowed": False,
        "error": "SealTamperedError",
        "detail": steps["tampered_payload"]["detail"],
    }
    assert steps["status_after_tamper"] == "unconsumed"
    assert steps["approved_payload"]["allowed"] is True
    assert steps["approved_payload"]["verified_payload_matches"] is True
    assert steps["replay"]["error"] == "SealConsumedError"
    assert steps["status_after_replay"] == "consumed"
    money = report["money"]
    assert money["partial"]["status"] == "unknown"
    assert money["partial"]["missing_sources"] == ["payroll"]
    assert money["complete"] == {
        "status": "known",
        "cents": 1424955,
        "currency": "USD",
        "decimal": "14249.55",
    }
    assert money["all_confirmed_zero"]["decimal"] == "0.00"
    assert "Approval consumed once." in out
    assert "executed" not in out
    assert "Result: OK" in out


def test_demo_runs_as_module():
    proc = subprocess.run(
        [sys.executable, "-m", "totum_controls.demo"], capture_output=True, text=True, check=False
    )
    assert proc.returncode == 0, proc.stderr
    assert "Result: OK" in proc.stdout
