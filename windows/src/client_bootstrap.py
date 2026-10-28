"""Client-side CSR/TLS bootstrap; the private key stays on this client.
The configured CA and endpoint are operator-provided, never taken from a reply.
Steam identity/game verification is performed by the independent Spring server.
"""
import argparse,base64,hashlib,json,os,ssl,time,urllib.request,urllib.error
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from cryptography.x509.oid import NameOID,ExtendedKeyUsageOID
from client_rotation import write_transition

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):return None

def prepare_rotation(endpoint,ca,output):
    """Stage the next public certificate. Never modify loaded game credentials.
    Promotion requires the native per-connection loader, a separate live gate.
    """
    from urllib.parse import urlsplit
    from datetime import timezone
    import re
    uri=urlsplit(endpoint)
    if uri.scheme!='https' or not uri.hostname or uri.username or uri.password or uri.query or uri.fragment or uri.path!='/api/v1/steam/certificate/rotate':raise ValueError('Invalid certificate rotation endpoint')
    current=json.loads((output/'session.private').read_text())
    if not re.fullmatch(r'[A-Za-z0-9_-]{43}',current.get('playerKey','')) or not re.fullmatch(r'[a-f0-9]{64}',current.get('fingerprint','')):raise ValueError('Invalid saved session')
    key=serialization.load_pem_private_key((output/'client.key').read_bytes(),password=None)
    old=x509.load_pem_x509_certificate((output/'client.crt').read_bytes())
    trusted=x509.load_pem_x509_certificate((output/'client-ca.crt').read_bytes())
    if old.fingerprint(hashes.SHA256()).hex()!=current['fingerprint'] or old.public_key().public_numbers()!=key.public_key().public_numbers():raise ValueError('Loaded identity mismatch')
    for name in ('client-next.crt','rotation.private'):
        if (output/name).exists():raise RuntimeError('A prepared transition already exists')
    csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'awesomever-client')])).sign(key,hashes.SHA256())
    body=json.dumps({'csr':csr.public_bytes(serialization.Encoding.PEM).decode('ascii'),'playerKey':current['playerKey'],'fingerprint':current['fingerprint']}).encode('utf-8')
    context=ssl.create_default_context(cafile=str(ca));context.minimum_version=ssl.TLSVersion.TLSv1_2
    opener=urllib.request.build_opener(urllib.request.HTTPSHandler(context=context),NoRedirect())
    with opener.open(urllib.request.Request(endpoint,data=body,headers={'Content-Type':'application/json'},method='POST'),timeout=45) as response:
        if response.status!=200:raise RuntimeError('Certificate rotation refused')
        raw=response.read(32769)
    if len(raw)>32768:raise RuntimeError('Rotation response bounds')
    reply=json.loads(raw);now=int(time.time()*1000)
    if set(reply)!={'certificatePem','authorityPem','fingerprint','expiresAt','previousAcceptedUntil'} or not re.fullmatch(r'[a-f0-9]{64}',reply['fingerprint']) or reply['fingerprint']==current['fingerprint'] or type(reply['expiresAt'])!=int or type(reply['previousAcceptedUntil'])!=int:raise RuntimeError('Invalid rotation response')
    leaf=x509.load_pem_x509_certificate(reply['certificatePem'].encode('ascii'));authority=x509.load_pem_x509_certificate(reply['authorityPem'].encode('ascii'))
    if authority.fingerprint(hashes.SHA256())!=trusted.fingerprint(hashes.SHA256()):raise RuntimeError('Rotation changed the client authority')
    authority.public_key().verify(leaf.signature,leaf.tbs_certificate_bytes,padding.PKCS1v15(),leaf.signature_hash_algorithm)
    def expiry(cert):
        stamp=cert.not_valid_after_utc if hasattr(cert,'not_valid_after_utc') else cert.not_valid_after.replace(tzinfo=timezone.utc)
        return int(stamp.timestamp()*1000)
    if leaf.public_key().public_numbers()!=key.public_key().public_numbers() or leaf.fingerprint(hashes.SHA256()).hex()!=reply['fingerprint'] or leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or ExtendedKeyUsageOID.CLIENT_AUTH not in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:raise RuntimeError('Invalid replacement certificate')
    if reply['expiresAt']!=expiry(leaf) or reply['expiresAt']<=expiry(old) or not now<reply['previousAcceptedUntil']<=min(expiry(old),now+125000):raise RuntimeError('Invalid rotation lifetime')
    write_transition(output,reply['certificatePem'].encode('ascii'),{'fingerprint':reply['fingerprint'],'expiresAt':reply['expiresAt'],'previousFingerprint':current['fingerprint'],'previousAcceptedUntil':reply['previousAcceptedUntil']})
    return {'certificatePrepared':True,'loadedCertificateUnchanged':True,'clientPrivateKeyUnchanged':True,'nativePromotionImplemented':False}

def renew(endpoint,ca,ticket_file,output):
    from urllib.parse import urlsplit
    import re
    uri=urlsplit(endpoint)
    if uri.scheme!='https' or not uri.hostname or uri.username or uri.password or uri.query or uri.fragment or uri.path!='/api/v1/steam/renew':raise ValueError('Invalid private renewal endpoint')
    raw=ticket_file.read_bytes()
    if not 32<=len(raw)<=2560:raise ValueError('Invalid client ticket bounds')
    current=json.loads((output/'session.private').read_text())
    if not re.fullmatch(r'[A-Za-z0-9_-]{43}',current.get('playerKey','')) or not re.fullmatch(r'[a-f0-9]{64}',current.get('fingerprint','')):raise ValueError('Invalid saved client session')
    leaf=x509.load_pem_x509_certificate((output/'client.crt').read_bytes())
    if leaf.fingerprint(hashes.SHA256()).hex()!=current['fingerprint']:raise ValueError('Saved certificate fingerprint mismatch')
    body=json.dumps({'ticket':base64.b64encode(raw).decode('ascii'),'playerKey':current['playerKey'],'fingerprint':current['fingerprint']}).encode('utf-8')
    context=ssl.create_default_context(cafile=str(ca));context.minimum_version=ssl.TLSVersion.TLSv1_2
    opener=urllib.request.build_opener(urllib.request.HTTPSHandler(context=context),NoRedirect())
    with opener.open(urllib.request.Request(endpoint,data=body,headers={'Content-Type':'application/json'},method='POST'),timeout=45) as response:
        if response.status!=200:raise RuntimeError('Steam renewal refused')
        raw_reply=response.read(32769)
    if len(raw_reply)>32768:raise RuntimeError('Renewal response bounds')
    reply=json.loads(raw_reply);now=int(time.time()*1000)
    if set(reply)!={'expiresAt','certificateExpiresAt','fingerprint'} or reply['fingerprint']!=current['fingerprint'] or type(reply['expiresAt'])!=int or type(reply['certificateExpiresAt'])!=int or not now<reply['expiresAt']<=reply['certificateExpiresAt']:raise RuntimeError('Invalid Steam renewal response')
    if reply['certificateExpiresAt']!=current['expiresAt']:raise RuntimeError('Renewal changed the loaded certificate lifetime')
    current['leaseExpiresAt']=reply['expiresAt']
    stage=output/'session-renewed.private'
    with stage.open('xb') as stream:stream.write(json.dumps(current).encode('utf-8'))
    stage.chmod(0o600);stage.replace(output/'session.private')
    return {'steamLeaseRenewed':True,'loadedCertificateUnchanged':True,'expiresAt':reply['expiresAt'],'privateCredentialsPublished':False}

def bootstrap(endpoint,ca,ticket_file,output):
    from urllib.parse import urlsplit
    uri=urlsplit(endpoint)
    if uri.scheme!='https' or not uri.hostname or uri.username or uri.password or uri.query or uri.fragment or uri.path!='/api/v1/steam/bootstrap':raise ValueError('Invalid private bootstrap endpoint')
    raw=ticket_file.read_bytes()
    if not 32<=len(raw)<=2560:raise ValueError('Invalid client ticket bounds')
    output.mkdir(exist_ok=True)
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    csr=x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'awesomever-client')])).sign(key,hashes.SHA256())
    body=json.dumps({'ticket':base64.b64encode(raw).decode('ascii'),'csr':csr.public_bytes(serialization.Encoding.PEM).decode('ascii')}).encode('utf-8')
    context=ssl.create_default_context(cafile=str(ca));context.minimum_version=ssl.TLSVersion.TLSv1_2
    opener=urllib.request.build_opener(urllib.request.HTTPSHandler(context=context),NoRedirect())
    request=urllib.request.Request(endpoint,data=body,headers={'Content-Type':'application/json'},method='POST')
    with opener.open(request,timeout=45) as response:
        if response.status!=200:raise RuntimeError('Steam bootstrap refused')
        raw_reply=response.read(32769)
    if len(raw_reply)>32768:raise RuntimeError('Bootstrap reply exceeds bounds')
    reply=json.loads(raw_reply)
    if set(reply)!={'certificatePem','authorityPem','fingerprint','playerKey','expiresAt'}:raise RuntimeError('Bootstrap reply shape')
    leaf=x509.load_pem_x509_certificate(reply['certificatePem'].encode('ascii'));authority=x509.load_pem_x509_certificate(reply['authorityPem'].encode('ascii'))
    authority.public_key().verify(leaf.signature,leaf.tbs_certificate_bytes,padding.PKCS1v15(),leaf.signature_hash_algorithm)
    if leaf.public_key().public_numbers()!=key.public_key().public_numbers():raise RuntimeError('Certificate key does not match the client CSR')
    if leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca or ExtendedKeyUsageOID.CLIENT_AUTH not in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value:raise RuntimeError('Unexpected certificate authority/usage')
    if leaf.fingerprint(hashes.SHA256()).hex()!=reply['fingerprint'] or type(reply['expiresAt'])!=int or reply['expiresAt']<=int(time.time()*1000):raise RuntimeError('Expired or mismatched certificate')
    import re
    if not re.fullmatch(r'[A-Za-z0-9_-]{43}',reply['playerKey']):raise RuntimeError('Invalid private player credential')
    files={'client.key':key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()),
           'client.crt':reply['certificatePem'].encode('ascii'),'client-ca.crt':reply['authorityPem'].encode('ascii'),
           'session.private':json.dumps({'playerKey':reply['playerKey'],'fingerprint':reply['fingerprint'],'expiresAt':reply['expiresAt']}).encode('utf-8')}
    for name,data in files.items():
        target=output/name
        if target.exists():raise RuntimeError('Client output already exists')
        with target.open('xb') as stream:stream.write(data)
        target.chmod(0o600)
    return {'clientPrivateKeyGeneratedLocally':True,'csrPublicKeyMatchesCertificate':True,'serverCertificateValidated':True,'certificateFingerprint':reply['fingerprint'],'privateCredentialsPublished':False}

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--endpoint',required=True);parser.add_argument('--ca',required=True,type=Path);parser.add_argument('--ticket',type=Path);parser.add_argument('--output',required=True,type=Path);modes=parser.add_mutually_exclusive_group();modes.add_argument('--renew',action='store_true');modes.add_argument('--prepare-rotation',action='store_true');args=parser.parse_args()
    try:
        if args.prepare_rotation:print(json.dumps(prepare_rotation(args.endpoint,args.ca,args.output)))
        else:
            if args.ticket is None:raise ValueError('A Steam ticket is required')
            print(json.dumps((renew if args.renew else bootstrap)(args.endpoint,args.ca,args.ticket,args.output)))
    except Exception as failed:print('Client bootstrap failed: '+type(failed).__name__);raise SystemExit(1)
