"""End-to-end tests for the two-gateway deployment preflight."""
import json
import os
import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).parents[1] / "deploy" / "preflight-federation-pair.py"


def _openssl(*args):
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True, text=True)


def _issue_identity(root: Path, side: str, hostname: str):
    ca_key, ca = root / f"{side}-ca.key", root / f"{side}-ca.pem"
    _openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", ca_key,
             "-out", ca, "-days", "90", "-subj", f"/CN={side}-test-ca",
             "-addext", "basicConstraints=critical,CA:TRUE",
             "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    tls = root / side
    tls.mkdir()
    # The receiver trusts the remote side's CA bundle.
    (tls / "ca.pem").write_text((root / ("east-ca.pem" if side == "west" else "west-ca.pem")).read_text()
                                 if (root / ("east-ca.pem" if side == "west" else "west-ca.pem")).exists() else "")
    result = {}
    for kind, eku, san in (("client", "clientAuth", ""), ("server", "serverAuth", f"subjectAltName=DNS:{hostname}\n")):
        key, csr, cert = tls / f"{kind}.key", tls / f"{kind}.csr", tls / f"{kind}.pem"
        _openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                 "-out", csr, "-subj", f"/CN={side}-{kind}")
        ext = tls / f"{kind}.ext"
        ext.write_text(f"{san}extendedKeyUsage={eku}\nkeyUsage=digitalSignature,keyEncipherment\n")
        _openssl("x509", "-req", "-in", csr, "-CA", ca, "-CAkey", ca_key,
                 "-CAcreateserial", "-out", cert, "-days", "60", "-extfile", ext)
        key.chmod(0o600)
        result[kind] = (cert, key)
    return ca, tls, result


def _env(path: Path, values: dict):
    path.write_text("".join(f"{k}={v}\n" for k, v in values.items()))
    return path


def _fixture(root: Path):
    west_ca, west_tls, west = _issue_identity(root, "west", "west-gw.example.org")
    east_ca, east_tls, east = _issue_identity(root, "east", "east-gw.example.org")
    # Set reciprocal receiver trust bundles after both roots exist.
    (west_tls / "ca.pem").write_text(east_ca.read_text())
    (east_tls / "ca.pem").write_text(west_ca.read_text())
    values = {}
    for side, gateway_id, peer_id, dbname, peer_host, tls in (
        ("west", "gateway-west", "gateway-east", "west_db", "east-gw.example.org", west_tls),
        ("east", "gateway-east", "gateway-west", "east_db", "west-gw.example.org", east_tls),
    ):
        runtime = _env(root / f"{side}.runtime", {
            "IILP_GATEWAY_ID": gateway_id,
            "IILP_DATABASE_URL": f"postgresql://iilp@{side}-db.example.org:5432/{dbname}?sslmode=verify-full",
            "IILP_ADMIN_KEY": "A" * 48,
            "IILP_TOKEN_PEPPER": "P" * 48,
        })
        worker = _env(root / f"{side}.worker", {
            "IILP_GATEWAY_ID": gateway_id,
            "IILP_FEDERATION_ENDPOINTS": json.dumps({peer_id: f"https://{peer_host}"}),
            "IILP_FEDERATION_PEER_TOKENS": json.dumps({peer_id: "T" * 48}),
        })
        values[side] = {"runtime": runtime, "worker": worker, "tls": tls,
                        "server_cert": tls / "server.pem", "server_key": tls / "server.key"}
    return values


def _run(values):
    args = [sys.executable, str(SCRIPT)]
    for side in ("west", "east"):
        item = values[side]
        args += [f"--{side}-runtime", str(item["runtime"]),
                 f"--{side}-worker", str(item["worker"]),
                 f"--{side}-tls", str(item["tls"]),
                 f"--{side}-server-cert", str(item["server_cert"]),
                 f"--{side}-server-key", str(item["server_key"])]
    return subprocess.run(args, capture_output=True, text=True, env=os.environ.copy())


def test_preflight_accepts_independent_reciprocal_ca_roots(tmp_path):
    values = _fixture(tmp_path)
    result = _run(values)
    assert result.returncode == 0, result.stderr
    assert "PASS:" in result.stdout
    assert "A" * 48 not in result.stdout + result.stderr
    assert "T" * 48 not in result.stdout + result.stderr


def test_preflight_rejects_client_certificate_not_trusted_by_receiver(tmp_path):
    values = _fixture(tmp_path)
    # Break west's receiver trust: east must trust west's client cert.
    (values["east"]["tls"] / "ca.pem").write_text((tmp_path / "east-ca.pem").read_text())
    result = _run(values)
    assert result.returncode == 1
    assert "FAIL:" in result.stderr


def test_preflight_rejects_missing_required_admin_key_without_traceback(tmp_path):
    values = _fixture(tmp_path)
    values["west"]["runtime"].write_text(values["west"]["runtime"].read_text().replace("IILP_ADMIN_KEY=" + "A" * 48 + "\n", ""))
    result = _run(values)
    assert result.returncode == 1
    assert "FAIL: west admin key" in result.stderr
    assert "Traceback" not in result.stderr


def test_preflight_rejects_malformed_peer_map_as_operator_error(tmp_path):
    values = _fixture(tmp_path)
    worker = values["east"]["worker"]
    worker.write_text(worker.read_text().replace('"gateway-west":', 'gateway-west:'))
    result = _run(values)
    assert result.returncode == 1
    assert "federation endpoint/token maps must contain valid JSON objects" in result.stderr
    assert "Traceback" not in result.stderr


def test_preflight_rejects_endpoint_token_peer_mismatch(tmp_path):
    values = _fixture(tmp_path)
    worker = values["west"]["worker"]
    worker.write_text(worker.read_text().replace('IILP_FEDERATION_PEER_TOKENS={"gateway-east"', 'IILP_FEDERATION_PEER_TOKENS={"other-peer"'))
    result = _run(values)
    assert result.returncode == 1
    assert "endpoint and token maps must contain the same gateway ID" in result.stderr


def test_preflight_rejects_short_peer_token(tmp_path):
    values = _fixture(tmp_path)
    worker = values["east"]["worker"]
    worker.write_text(worker.read_text().replace("T" * 48, "short"))
    result = _run(values)
    assert result.returncode == 1
    assert "peer token must be at least 32 characters" in result.stderr
