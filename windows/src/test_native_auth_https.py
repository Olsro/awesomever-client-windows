"""Isolated HTTPS fixture for the native client; never authenticates Steam.

All keys and bogus tickets belong only to this temporary loopback test peer.
No private server, real account, game, production trust or network is changed.
"""
import base64
import datetime as dt
import hashlib
import http.server
import json
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID


def run(executable,session_executable=None):
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Isolated native auth test CA')])
    ca = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
          .serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(minutes=1))
          .not_valid_after(now+dt.timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True,path_length=0),True)
          .add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),True)
          .sign(key,hashes.SHA256()))
    server_key = rsa.generate_private_key(public_exponent=65537,key_size=2048)
    server = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')]))
              .issuer_name(name).public_key(server_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now-dt.timedelta(minutes=1)).not_valid_after(now+dt.timedelta(hours=4))
              .add_extension(x509.BasicConstraints(ca=False,path_length=None),True)
              .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),False)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False).sign(key,hashes.SHA256()))
    # Same pinned key, but a validity window that the local clock has not
    # reached: the client must retry once without the time check and still
    # enforce its pin and authority.
    future = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'localhost')]))
              .issuer_name(name).public_key(server_key.public_key()).serial_number(x509.random_serial_number())
              .not_valid_before(now+dt.timedelta(hours=2)).not_valid_after(now+dt.timedelta(hours=6))
              .add_extension(x509.BasicConstraints(ca=False,path_length=None),True)
              .add_extension(x509.SubjectAlternativeName([x509.DNSName('localhost')]),False)
              .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),False).sign(key,hashes.SHA256()))
    pem = lambda cert: cert.public_bytes(serialization.Encoding.PEM)
    pin = 'sha256//'+base64.b64encode(hashlib.sha256(server_key.public_key().public_bytes(
        serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).digest()).decode()
    mode = 'valid';operation = 0;seen = [];failures = [];session_mode=False;session_fingerprint=None
    paths=['/api/v1/steam/bootstrap','/api/v1/steam/renew','/api/v1/steam/certificate/rotate',
           '/api/v1/steam/recover','/api/v1/steam/session/status']

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'
        def log_message(self,*args): pass
        def do_POST(self):
            nonlocal session_fingerprint
            seen.append(self.path)
            try:
                op=paths.index(self.path) if session_mode else operation
                assert self.path == paths[op]
                length = int(self.headers['Content-Length']);assert 0 < length <= 16384
                assert self.headers['X-Awesomever-Client-Platform'] == 'windows' and self.headers['X-Awesomever-Client-Revision'] == '2'
                request = json.loads(self.rfile.read(length))
                assert set(request) == [{'ticket','csr'},{'ticket','playerKey','fingerprint'},
                    {'csr','playerKey','fingerprint'},{'ticket','csr','playerKey'},{'playerKey','fingerprint'}][op]
                if 'ticket' in request:assert base64.b64decode(request['ticket'],validate=True) == b'\1'+b'\0'*31
                if op:assert request['playerKey']=='A'*43
                if 'fingerprint' in request:assert request['fingerprint']==(session_fingerprint if session_mode else '0123456789abcdef'*4)
                if mode=='disconnect':self.close_connection=True;return
                if 'csr' in request:
                    csr = x509.load_pem_x509_csr(request['csr'].encode());assert csr.is_signature_valid
                    leaf = (x509.CertificateBuilder().subject_name(csr.subject).issuer_name(name).public_key(csr.public_key())
                        .serial_number(x509.random_serial_number()).not_valid_before(now-dt.timedelta(seconds=30))
                        .not_valid_after(now+dt.timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=False,path_length=None),True)
                        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),False).sign(key,hashes.SHA256()))
                    reply = {'certificatePem':pem(leaf).decode(),'authorityPem':pem(ca).decode(),
                         'fingerprint':leaf.fingerprint(hashes.SHA256()).hex(),'playerKey':'A'*43,
                             'expiresAt':int((now+dt.timedelta(hours=1)).timestamp()*1000)}
                    if session_mode:session_fingerprint=reply['fingerprint']
                    if op==2:
                        del reply['playerKey'];reply['previousAcceptedUntil']=int((now+dt.timedelta(seconds=60)).timestamp()*1000)
                elif op==1:reply={'fingerprint':request['fingerprint'],
                    'expiresAt':int((now+dt.timedelta(seconds=60)).timestamp()*1000),
                    'certificateExpiresAt':int((now+dt.timedelta(hours=1)).timestamp()*1000)}
                else:reply={'active':True}
                data = json.dumps(reply).encode();status = 200
                if mode == 'duplicate':data = data[:-1]+b',"expiresAt":1}'
                if mode == 'oversize':data = b' '*32769
                if mode == 'redirect':status = 307
                if mode in ('refused','limited','maintenance'):status = {'refused':403,'limited':429,'maintenance':503}[mode]
                self.send_response(status)
                self.send_header('Content-Type','text/html' if mode=='wrong_type' else 'application/json; charset=UTF-8')
                if mode=='duplicate_type':self.send_header('Content-Type','text/html')
                if mode=='redirect':self.send_header('Location','/must-not-follow')
                if mode=='chunked':self.send_header('Transfer-Encoding','chunked')
                else:self.send_header('Content-Length',str(len(data)))
                self.end_headers()
                if mode=='chunked':
                    for offset in range(0,len(data),97):
                        piece=data[offset:offset+97];self.wfile.write(('%x\r\n'%len(piece)).encode()+piece+b'\r\n')
                    self.wfile.write(b'0\r\n\r\n')
                else:self.wfile.write(data)
            except (BrokenPipeError,ConnectionResetError):pass
            except Exception as error:failures.append(type(error).__name__);self.close_connection=True

    with tempfile.TemporaryDirectory(prefix='av-native-auth-fixture-') as temporary:
        root=Path(temporary);(root/'ca.pem').write_bytes(pem(ca));(root/'server.pem').write_bytes(pem(server))
        (root/'server.key').write_bytes(server_key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
        (root/'server.key').chmod(0o600)
        httpd=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(root/'server.pem',root/'server.key');httpd.socket=context.wrap_socket(httpd.socket,server_side=True)
        thread=threading.Thread(target=httpd.serve_forever,daemon=True);thread.start()
        origin='https://localhost:'+str(httpd.server_port)
        checks=[]
        try:
            cases=[('valid',0,200),('chunked',0,200),('refused',4,403),('limited',5,429),('maintenance',5,503),
                   ('redirect',3,307),('duplicate',3,200),('wrong_type',3,200),('duplicate_type',3,200),('oversize',3,0),
                   ('wrong_pin',2,0),('wrong_host',2,0),('bad_origin',1,0),('bad_path',1,0),('userinfo',1,0),('disconnect',2,0)]
            for mode,result,status,operation in [(*case,0) for case in cases]+[('valid',0,200,op) for op in range(1,5)]:
                endpoint=origin.replace('localhost','127.0.0.1') if mode=='wrong_host' else origin
                if mode=='bad_origin':endpoint=origin.replace('https:','http:')
                if mode=='bad_path':endpoint+='/wrong'
                if mode=='userinfo':endpoint=endpoint.replace('://','://user@')
                selected_pin='sha256//'+'A'*43+'=' if mode=='wrong_pin' else pin
                before=len(seen)
                process=subprocess.run([executable,endpoint,str(root/'ca.pem'),selected_pin,str(result),str(status),str(operation)],capture_output=True,text=True,timeout=60)
                assert process.returncode==0,(mode,process.returncode,process.stdout,process.stderr)
                assert len(seen)-before==(0 if mode in ('wrong_pin','wrong_host','bad_origin','bad_path','userinfo') else 1),mode
                checks.append({'case':mode,'operation':paths[operation]})
            (root/'future.pem').write_bytes(pem(future))
            skewed=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
            future_context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);future_context.minimum_version=ssl.TLSVersion.TLSv1_2
            future_context.load_cert_chain(root/'future.pem',root/'server.key');skewed.socket=future_context.wrap_socket(skewed.socket,server_side=True)
            skewed_thread=threading.Thread(target=skewed.serve_forever,daemon=True);skewed_thread.start()
            try:
                skewed_origin='https://localhost:'+str(skewed.server_port);operation=0
                for mode,result,status,selected_pin,requests in [('valid',0,200,pin,1),('wrong_pin',2,0,'sha256//'+'A'*43+'=',0)]:
                    before=len(seen)
                    process=subprocess.run([executable,skewed_origin,str(root/'ca.pem'),selected_pin,str(result),str(status),'0'],capture_output=True,text=True,timeout=60)
                    assert process.returncode==0,('clock_'+mode,process.returncode,process.stdout,process.stderr)
                    assert len(seen)-before==requests,'clock_'+mode
                    checks.append({'case':'clock_skew_'+mode,'operation':paths[0]})
            finally:skewed.shutdown();skewed.server_close();skewed_thread.join()
            assert not failures,failures
            print(json.dumps({'fixtureOnly':True,'nativeHttpsCases':checks,'passed':True}))
            if session_executable:
                mode='valid';session_mode=True;before=len(seen)
                process=subprocess.run([session_executable,origin,str(root/'ca.pem'),pin],capture_output=True,text=True,timeout=120)
                assert process.returncode==0,(process.returncode,process.stdout,process.stderr)
                assert seen[before:]==[paths[0],paths[1]] and not failures,(seen[before:],failures)
                print(process.stdout.strip())
        finally:httpd.shutdown();httpd.server_close();thread.join()


if __name__=='__main__':run(sys.argv[1],sys.argv[2] if len(sys.argv)>2 else None)
