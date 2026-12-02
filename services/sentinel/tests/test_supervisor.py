import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "services" / "sentinel"))
from sentinel.supervisor import Supervisor


class SupervisorTests(unittest.TestCase):
    def config(self, incident_file):
        return {
            "check_interval_seconds": 30,
            "incident_file": str(incident_file),
            "services": [
                {"name": "api", "health_url": "http://127.0.0.1:8000/health"},
                {"name": "gateway", "health_url": "http://127.0.0.1:8100/health"}
            ]
        }

    def test_rejects_non_loopback_health_url(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = self.config(Path(tmp) / "incidents.jsonl")
            cfg["services"][0]["health_url"] = "https://example.com/health"
            with self.assertRaises(ValueError):
                Supervisor(cfg)

    def test_reports_healthy_services(self):
        class Response:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *args): return False
        with tempfile.TemporaryDirectory() as tmp:
            supervisor = Supervisor(self.config(Path(tmp) / "incidents.jsonl"))
            with patch("urllib.request.urlopen", return_value=Response()):
                self.assertEqual(supervisor.check_once(), {"api": True, "gateway": True})

    def test_failed_health_check_does_not_run_unconfigured_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            supervisor = Supervisor(self.config(Path(tmp) / "incidents.jsonl"))
            with patch("urllib.request.urlopen", side_effect=OSError("offline")):
                with patch("subprocess.run") as restart:
                    self.assertEqual(supervisor.check_once(), {"api": False, "gateway": False})
                    restart.assert_not_called()

if __name__ == "__main__":
    unittest.main()

[executed on device: localhost (dfbff9dd-c15f-4bca-9fe4-128c289bd343)]