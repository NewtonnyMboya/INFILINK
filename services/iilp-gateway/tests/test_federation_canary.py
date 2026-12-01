import importlib.util
import json
import os
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[1] / "deploy" / "run-federation-canary.py"
spec = importlib.util.spec_from_file_location("federation_canary", SCRIPT)
canary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(canary)


def _env_file(path: Path, gateway_id: str, peer_id: str) -> Path:
    values = {
        "IILP_GATEWAY_ID": gateway_id,
        "IILP_FEDERATION_ENDPOINTS": json.dumps({peer_id: "https://staging.invalid"}),
        "IILP_FEDERATION_PEER_TOKENS": json.dumps({peer_id: "S" * 48}),
        "IILP_FEDERATION_CA_FILE": "/tmp/ca.pem",
        "IILP_FEDERATION_CLIENT_CERT_FILE": "/tmp/client.pem",
        "IILP_FEDERATION_CLIENT_KEY_FILE": "/tmp/client.key",
    }
    path.write_text("".join(f"{key}={value}\n" for key, value in values.items()))
    path.chmod(0o600)
    return path


def test_canary_exercises_both_directions_and_duplicate_retry(tmp_path, monkeypatch, capsys):
    west_path = _env_file(tmp_path / "west.env", "gateway-west", "gateway-east")
    east_path = _env_file(tmp_path / "east.env", "gateway-east", "gateway-west")
    calls = []

    def fake_send(job):
        calls.append((os.environ["IILP_GATEWAY_ID"], job["destination"], job["message_id"]))
        duplicate = sum(1 for call in calls if call[2] == job["message_id"]) > 1
        return {"status": "accepted", "messageId": job["message_id"], "duplicate": duplicate}

    monkeypatch.setattr(canary.federation_adapter, "send_delivery", fake_send)
    monkeypatch.setattr("sys.argv", [str(SCRIPT), "--west-env", str(west_path),
                                     "--east-env", str(east_path), "--confirm-staging"])
    assert canary.main() == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "passed"
    assert [item["direction"] for item in result["directions"]] == ["west_to_east", "east_to_west"]
    assert len(calls) == 4
    assert calls[0][2] == calls[1][2]
    assert calls[2][2] == calls[3][2]


def test_canary_rejects_insecure_env_file_permissions(tmp_path):
    path = _env_file(tmp_path / "west.env", "gateway-west", "gateway-east")
    path.chmod(0o644)
    with pytest.raises(ValueError, match="permissions must be 0600"):
        canary.read_env(path)


def test_canary_rejects_mismatched_peer_map(tmp_path):
    path = _env_file(tmp_path / "west.env", "gateway-west", "wrong-peer")
    values = canary.read_env(path)
    with pytest.raises(ValueError, match="exactly the opposite gateway"):
        canary.run_direction("west_to_east", values, "gateway-east")


def test_canary_rejects_duplicate_env_keys(tmp_path):
    path = _env_file(tmp_path / "west.env", "gateway-west", "gateway-east")
    path.write_text(path.read_text() + "IILP_GATEWAY_ID=other\n")
    with pytest.raises(ValueError, match="duplicate environment key"):
        canary.read_env(path)
