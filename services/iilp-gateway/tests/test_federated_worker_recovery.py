"""Two-gateway retry and crash-after-acceptance recovery over PostgreSQL + mTLS."""
import json, os, socket, ssl, subprocess, sys, time, uuid
from datetime import datetime, timezone
from pathlib import Path
import httpx
import pytest
ROOT = Path(__file__).resolve().parents[1]
WEST_URL = os.getenv("IILP_TEST_POSTGRES_URL", "").strip()
EAST_URL = os.getenv("IILP_TEST_POSTGRES_PEER_URL", "").strip()

def _port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0)); return s.getsockname()[1]

def _certs(d):
    def run(*a): subprocess.run(["openssl", *map(str,a)], check=True, capture_output=True)
    ca, cak = d/"ca.pem", d/"ca.key"
    run("req","-x509","-newkey","rsa:2048","-nodes","-keyout",cak,"-out",ca,"-days","2","-subj","/CN=IILP-Test-CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign")
    out={"ca":ca}
    for n,cn,exttext in [("server","localhost","subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth"),("client","gateway-west","extendedKeyUsage=clientAuth")]:
        key,csr,cert=(d/f"{n}.{x}" for x in ("key","csr","pem"))
        run("req","-new","-newkey","rsa:2048","-nodes","-keyout",key,"-out",csr,"-subj",f"/CN={cn}")
        ef=d/f"{n}.ext"; ef.write_text(exttext+"\n")
        run("x509","-req","-in",csr,"-CA",ca,"-CAkey",cak,"-CAcreateserial","-out",cert,"-days","2","-extfile",ef)
        out[n+"_key"],out[n+"_cert"]=key,cert
    return out

_SENDER = r'''import http.client,ssl,sys,os,delivery_worker,federation_adapter
from urllib.parse import urlsplit
def transport(url,body,headers,timeout,ca_file,cert_file,key_file):
 p=urlsplit(url); ctx=ssl.create_default_context(cafile=ca_file); ctx.load_cert_chain(cert_file,key_file); c=http.client.HTTPSConnection(p.hostname,p.port,timeout=timeout,context=ctx)
 try:
  c.request("POST","/api/iilp/v1/federation/messages",body=body,headers=headers); r=c.getresponse(); return r.status,r.read(65537)
 finally: c.close()
federation_adapter._post_mtls=transport
def send(job):
 result=federation_adapter.send_delivery(job)
 if os.getenv("IILP_TEST_CRASH_AFTER_ACK")=="1": os._exit(86)
 return result
print("processed="+str(delivery_worker.process_one(send)))'''

def _worker(env):
    return subprocess.run([sys.executable,"-c",_SENDER],cwd=ROOT,env=env,text=True,capture_output=True,timeout=30)

def test_two_gateways_retry_and_recover_after_worker_crashes_post_acceptance(tmp_path):
    if not WEST_URL or not EAST_URL: pytest.skip("Set both IILP_TEST_POSTGRES_URL and IILP_TEST_POSTGRES_PEER_URL to separate disposable *_test databases")
    import psycopg
    from psycopg.conninfo import conninfo_to_dict, make_conninfo
    for url in (WEST_URL,EAST_URL):
        if not conninfo_to_dict(url).get("dbname","").endswith("_test"):
            raise RuntimeError("Both PostgreSQL URLs must target dedicated *_test databases")
    west_schema="gw_west_"+uuid.uuid4().hex[:12]
    east_schema="gw_east_"+uuid.uuid4().hex[:12]
    with psycopg.connect(WEST_URL) as setup_conn:
        setup_conn.execute(f'CREATE SCHEMA "{west_schema}"')
    with psycopg.connect(EAST_URL) as setup_conn:
        setup_conn.execute(f'CREATE SCHEMA "{east_schema}"')
    west_url, east_url = WEST_URL, EAST_URL
    old_pgoptions=os.environ.get("PGOPTIONS")
    west_id="gateway-west-01"; partner="recovery-"+uuid.uuid4().hex[:16]; mid="retry-"+uuid.uuid4().hex
    admin_key,pepper="A"*48,"P"*48; now=datetime.now(timezone.utc).isoformat()
    # Initialize each isolated gateway database with the real production migrations.
    script="import app; app.init_db()"
    for url in (west_url,east_url):
        schema = west_schema if url == west_url else east_schema
        env={**os.environ,"PGOPTIONS":f"-c search_path={schema}","IILP_DATABASE_URL":url,"IILP_DB_PATH":"unused","IILP_ADMIN_KEY":admin_key,"IILP_TOKEN_PEPPER":pepper}
        p=subprocess.run([sys.executable,"-c",script],cwd=ROOT,env=env,text=True,capture_output=True,timeout=30)
        assert p.returncode==0,p.stderr
    os.environ["PGOPTIONS"] = f"-c search_path={west_schema}"
    with psycopg.connect(west_url) as c:
        c.execute("INSERT INTO partners(partner_id,display_name,token_hash,status,created_at) VALUES (%s,%s,%s,'active',%s)",(partner,"recovery test","hash",now))
        c.execute("INSERT INTO messages(partner_id,message_id,destination,message_type,timestamp,payload_json,received_at,logical_address,route_kind) VALUES (%s,%s,'gateway-east-01','invoice.created',%s,%s,%s,NULL,'federated')",(partner,mid,now,json.dumps({"invoice":"INV-RECOVERY"}),now))
        c.execute("INSERT INTO delivery_jobs(partner_id,message_id,status,attempt_count,available_at,created_at,updated_at) VALUES (%s,%s,'pending',0,%s,%s,%s)",(partner,mid,now,now,now))
    certs=_certs(tmp_path); port=_port(); endpoint=f"https://localhost:{port}"
    west_env={**os.environ,"PGOPTIONS":f"-c search_path={west_schema}","IILP_DATABASE_URL":west_url,"IILP_DB_PATH":"unused","IILP_ADMIN_KEY":admin_key,"IILP_TOKEN_PEPPER":pepper,"IILP_GATEWAY_ID":west_id,"IILP_FEDERATION_ENDPOINTS":json.dumps({"gateway-east-01":endpoint}),"IILP_FEDERATION_PEER_TOKENS":json.dumps({"gateway-east-01":"X"*48}),"IILP_FEDERATION_CA_FILE":str(certs["ca"]),"IILP_FEDERATION_CLIENT_CERT_FILE":str(certs["client_cert"]),"IILP_FEDERATION_CLIENT_KEY_FILE":str(certs["client_key"]),"IILP_FEDERATION_TIMEOUT_SECONDS":"2","IILP_DELIVERY_LEASE_SECONDS":"3"}
    # East is down. The real worker process must record a retry in West's PostgreSQL outbox.
    first=_worker(west_env); assert first.returncode==0,first.stderr
    with psycopg.connect(west_url) as c: row=c.execute("SELECT status,attempt_count,last_error FROM delivery_jobs WHERE partner_id=%s AND message_id=%s",(partner,mid)).fetchone()
    assert "processed=True" in first.stdout, f"worker output={first.stdout!r}; error={first.stderr!r}; job={row!r}"
    assert row[0:2]==("pending",1) and "delivery adapter failed" in row[2]
    east_env={**os.environ,"PGOPTIONS":f"-c search_path={east_schema}","IILP_DATABASE_URL":east_url,"IILP_DB_PATH":"unused","IILP_ADMIN_KEY":admin_key,"IILP_TOKEN_PEPPER":pepper,"IILP_GATEWAY_ID":"gateway-east-01"}
    cmd=[sys.executable,"-m","uvicorn","app:app","--host","127.0.0.1","--port",str(port),"--ssl-certfile",str(certs["server_cert"]),"--ssl-keyfile",str(certs["server_key"]),"--ssl-ca-certs",str(certs["ca"]),"--ssl-cert-reqs","2","--log-level","warning"]
    log=open(tmp_path/"east.log","ab"); receiver=subprocess.Popen(cmd,cwd=ROOT,env=east_env,stdout=log,stderr=subprocess.STDOUT)
    tls=ssl.create_default_context(cafile=str(certs["ca"])); tls.load_cert_chain(str(certs["client_cert"]),str(certs["client_key"]))
    client=httpx.Client(verify=tls,timeout=5,trust_env=False)
    try:
        deadline=time.monotonic()+20
        while time.monotonic()<deadline:
            if receiver.poll() is not None: raise AssertionError("East gateway exited")
            try:
                if client.get(endpoint+"/health").status_code==200: break
            except Exception: time.sleep(.15)
        else: raise AssertionError("East gateway failed to start")
        auth={"Authorization":"Bearer "+admin_key}
        reg=client.post(endpoint+"/api/iilp/v1/federation/peers",headers=auth,json={"gateway_id":west_id,"display_name":"West Gateway"})
        assert reg.status_code==201,reg.text; token=reg.json()["api_token"]
        assert client.post(endpoint+f"/api/iilp/v1/federation/peers/{west_id}/activate",headers=auth).status_code==200
        west_env["IILP_FEDERATION_PEER_TOKENS"]=json.dumps({"gateway-east-01":token})
        with psycopg.connect(west_url) as c: c.execute("UPDATE delivery_jobs SET available_at=%s WHERE partner_id=%s AND message_id=%s",(datetime.now(timezone.utc).isoformat(),partner,mid))
        second=_worker(west_env); assert second.returncode==0,second.stderr
        with psycopg.connect(west_url) as c: state=c.execute("SELECT status,attempt_count FROM delivery_jobs WHERE partner_id=%s AND message_id=%s",(partner,mid)).fetchone()
        os.environ["PGOPTIONS"] = f"-c search_path={east_schema}"
        with psycopg.connect(east_url) as c: inbox=c.execute("SELECT source_gateway_id,message_id,partner_id FROM federation_inbox WHERE message_id=%s",(mid,)).fetchall()
        assert state==("delivered",2)
        assert inbox==[(west_id,mid,partner)]

        # Crash after East has durably accepted the message but before West
        # can execute its fenced _mark_delivered transaction.
        crash_mid="crash-"+uuid.uuid4().hex
        crash_now=datetime.now(timezone.utc).isoformat()
        os.environ["PGOPTIONS"] = f"-c search_path={west_schema}"
        with psycopg.connect(west_url) as c:
            c.execute("INSERT INTO messages(partner_id,message_id,destination,message_type,timestamp,payload_json,received_at,logical_address,route_kind) VALUES (%s,%s,'gateway-east-01','invoice.created',%s,%s,%s,NULL,'federated')",(partner,crash_mid,crash_now,json.dumps({"invoice":"INV-CRASH-RECOVERY"}),crash_now))
            c.execute("INSERT INTO delivery_jobs(partner_id,message_id,status,attempt_count,available_at,created_at,updated_at) VALUES (%s,%s,'pending',0,%s,%s,%s)",(partner,crash_mid,crash_now,crash_now,crash_now))
        crash_env={**west_env,"IILP_TEST_CRASH_AFTER_ACK":"1"}
        crashed=_worker(crash_env)
        assert crashed.returncode==86, f"expected simulated crash after remote ACK; rc={crashed.returncode}; out={crashed.stdout}; err={crashed.stderr}"
        with psycopg.connect(west_url) as c:
            crashed_state=c.execute("SELECT status,attempt_count,lease_expires_at FROM delivery_jobs WHERE partner_id=%s AND message_id=%s",(partner,crash_mid)).fetchone()
        assert crashed_state[0:2]==("processing",1), crashed_state
        os.environ["PGOPTIONS"] = f"-c search_path={east_schema}"
        with psycopg.connect(east_url) as c:
            accepted=c.execute("SELECT count(*) FROM federation_inbox WHERE source_gateway_id=%s AND message_id=%s",(west_id,crash_mid)).fetchone()[0]
        assert accepted==1

        # Let the abandoned lease expire, then run a fresh worker process.
        time.sleep(3.2)
        recovered=_worker(west_env)
        assert recovered.returncode==0, recovered.stderr
        os.environ["PGOPTIONS"] = f"-c search_path={west_schema}"
        with psycopg.connect(west_url) as c:
            recovered_state=c.execute("SELECT status,attempt_count FROM delivery_jobs WHERE partner_id=%s AND message_id=%s",(partner,crash_mid)).fetchone()
        os.environ["PGOPTIONS"] = f"-c search_path={east_schema}"
        with psycopg.connect(east_url) as c:
            duplicate_count=c.execute("SELECT count(*) FROM federation_inbox WHERE source_gateway_id=%s AND message_id=%s",(west_id,crash_mid)).fetchone()[0]
        assert recovered_state==("delivered",2), recovered_state
        assert duplicate_count==1, duplicate_count
        os.environ["PGOPTIONS"] = f"-c search_path={west_schema}"
    finally:
        client.close(); receiver.terminate()
        try: receiver.wait(timeout=3)
        except subprocess.TimeoutExpired: receiver.kill(); receiver.wait(timeout=3)
        log.close()
        os.environ["PGOPTIONS"] = f"-c search_path={west_schema}"
        with psycopg.connect(west_url) as c:
            c.execute("DELETE FROM audit_events WHERE partner_id=%s",(partner,)); c.execute("DELETE FROM messages WHERE partner_id=%s",(partner,)); c.execute("DELETE FROM partners WHERE partner_id=%s",(partner,))
