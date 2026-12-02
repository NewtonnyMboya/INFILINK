"""Bounded, dependency-aware INFILINK service supervisor."""
from __future__ import annotations
import argparse, json, logging, os, signal, subprocess, time, urllib.request
from datetime import datetime, timezone
from pathlib import Path
STOP = False

def record(path, **data):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try: os.write(fd, (json.dumps({"timestamp": datetime.now(timezone.utc).isoformat(), **data}, sort_keys=True) + "\n").encode())
    finally: os.close(fd)

class Supervisor:
    def __init__(self, config):
        self.interval = max(5, int(config.get("check_interval_seconds", 30)))
        self.audit = Path(config.get("incident_file", "./var/sentinel-incidents.jsonl"))
        self.services = config["services"]
        names = {s["name"] for s in self.services}
        if len(names) != len(self.services): raise ValueError("duplicate service names")
        for s in self.services:
            if not s["health_url"].startswith(("http://127.0.0.1", "http://localhost")): raise ValueError("health URL must be loopback")
            if set(s.get("dependencies", [])) - names: raise ValueError("unknown dependency")
            s.update({"restart_command": s.get("restart_command", []), "max_restarts": s.get("max_restarts", 5),
                      "backoff_seconds": s.get("backoff_seconds", 5), "_restarts": 0, "_next": 0, "_last_error": ""})

    def check_once(self):
        results, now = {}, time.monotonic()
        for s in self.services:
            name = s["name"]
            if any(not results.get(d, False) for d in s.get("dependencies", [])):
                results[name] = False
                continue
            try:
                req = urllib.request.Request(s["health_url"], headers={"User-Agent": "INFILINK-SENTINEL/1.0"})
                with urllib.request.urlopen(req, timeout=float(s.get("timeout_seconds", 3))) as response:
                    healthy = response.status == 200
                error = "" if healthy else "non_200"
            except Exception as exc:
                healthy, error = False, type(exc).__name__
            results[name] = healthy
            if healthy:
                if s["_last_error"]: record(self.audit, service=name, event="recovered")
                s["_last_error"], s["_restarts"], s["_next"] = "", 0, 0
                continue
            if error != s["_last_error"]: record(self.audit, service=name, event="health_check_failed", error=error)
            s["_last_error"] = error
            command = s["restart_command"]
            if command and s["_restarts"] < int(s["max_restarts"]) and now >= s["_next"]:
                try:
                    subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=30, check=True, close_fds=True)
                    s["_restarts"] += 1
                    delay = min(300, int(s["backoff_seconds"]) * 2 ** (s["_restarts"] - 1))
                    s["_next"] = now + delay
                    record(self.audit, service=name, event="restart_requested", attempt=s["_restarts"], backoff_seconds=delay)
                except Exception as exc: record(self.audit, service=name, event="restart_failed", error=type(exc).__name__)
        return results

    def run(self):
        logging.info("supervisor started; interval=%ss", self.interval)
        record(self.audit, service="supervisor", event="started")
        while not STOP:
            started = time.monotonic()
            try: logging.info("health=%s", json.dumps(self.check_once(), sort_keys=True))
            except Exception: logging.exception("supervision cycle failed")
            deadline = started + self.interval
            while not STOP and time.monotonic() < deadline: time.sleep(min(1, deadline - time.monotonic()))
        record(self.audit, service="supervisor", event="stopped")

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", default=os.getenv("SENTINEL_SUPERVISOR_CONFIG", "./supervisor.json"))
    args = parser.parse_args()
    supervisor = Supervisor(json.loads(Path(args.config).read_text()))
    def stop(*_):
        global STOP
        STOP = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    logging.basicConfig(level=os.getenv("SENTINEL_LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
    supervisor.run()

if __name__ == "__main__": main()

[executed on device: localhost (dfbff9dd-c15f-4bca-9fe4-128c289bd343)]