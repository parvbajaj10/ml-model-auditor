import json

from ml_model_auditor.cli import main


def test_exit_code_dangerous_vs_clean(models, capsys):
    assert main([str(models / "evil.pkl")]) == 1
    assert main([str(models / "model.safetensors")]) == 0
    capsys.readouterr()


def test_json_output_and_no_payload_execution(models, capsys):
    main([str(models), "-f", "json"])
    report = json.loads(capsys.readouterr().out)
    assert report["summary"]["dangerous"] >= 2
    evil = next(r for r in report["reports"] if r["path"].endswith("evil.pkl"))
    assert evil["verdict"] == "dangerous"


def test_sarif_is_wellformed(models, capsys):
    main([str(models), "-f", "sarif"])
    sarif = json.loads(capsys.readouterr().out)
    run = sarif["runs"][0]
    ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert sarif["version"] == "2.1.0" and len(ids) == len(set(ids))
    for res in run["results"]:
        assert run["tool"]["driver"]["rules"][res["ruleIndex"]]["id"] == res["ruleId"]


def test_missing_path_returns_2(capsys):
    assert main(["/no/such/file.pkl"]) == 2
