"""One-off AEAD inputs, streaming recipient-only AEAD APK; never load user code."""
import os,sys,hashlib,base64,json,re
from pathlib import Path
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from cryptography.hazmat.primitives.asymmetric import padding,rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
OA=padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=b'kk-private-release-v1');MAGIC=b'KKR1'
def check(v,msg):
 if not v:raise ValueError(msg)
def b64(b):return base64.b64encode(b).decode()
def sha(b):return hashlib.sha256(b).hexdigest()
def whash(p):
 with open(p,'rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def write(p,b):
 with open(p,'xb') as f:f.write(b);f.flush();os.fsync(f.fileno())
def keys(d):
 k=rsa.generate_private_key(public_exponent=65537,key_size=3072);write(d/'recipient.key',k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()));return k.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo)
def pack(key,aad,data):
 n=os.urandom(12);return n+AESGCM(key).encrypt(n,data,aad.encode())
def unpack(key,aad,data):return AESGCM(key).decrypt(data[:12],data[12:],aad.encode())
def transfer(src,out,ctx,remain):
 while remain:
  x=src.read(min(remain,1024*1024));check(x,'truncated input');out.write(ctx.update(x));remain-=len(x)
 out.write(ctx.finalize())
def encrypt(src,out,pub,ident):
 k=os.urandom(32);iv=os.urandom(12);wrap=serialization.load_pem_public_key(pub).encrypt(k,OA);header=MAGIC+len(wrap).to_bytes(2,'big')+wrap+iv;e=Cipher(algorithms.AES(k),modes.GCM(iv)).encryptor();e.authenticate_additional_data(header+ident.encode());
 with src.open('rb') as f,out.open('xb') as o:o.write(header);transfer(f,o,e,src.stat().st_size);o.write(e.tag)
def decrypt(src,out,priv,ident):
 with src.open('rb') as f:
  h=f.read(6);check(h[:4]==MAGIC and int.from_bytes(h[4:],'big')==384,'invalid envelope');wrap=f.read(384);iv=f.read(12);header=h+wrap+iv;start=f.tell();remain=src.stat().st_size-start-16;check(0<remain<=1024**3,'invalid size');f.seek(-16,2);tag=f.read(16);f.seek(start);k=serialization.load_pem_private_key(priv,password=None).decrypt(wrap,OA);e=Cipher(algorithms.AES(k),modes.GCM(iv,tag)).decryptor();e.authenticate_additional_data(header+ident.encode());
  # The caller uses a unique untrusted staging path; only authenticated bytes can be delivered.
  with out.open('xb') as o:transfer(f,o,e,remain)
if __name__=='__main__':
 os.umask(0o077);p=Path(__file__).resolve().parent;m=json.loads((p/'job.json').read_text());mode=sys.argv[1];ident=m['id'];work=Path.cwd()
 if mode in ('patch','asset'):
  k=base64.b64decode(os.environ.pop('INPUT_KEY'),validate=True);raw=unpack(k,ident+':'+mode,(p/(mode+'.enc')).read_bytes());check(sha(raw)==m[mode+'Sha'],'unexpected input');dest=work/m['assetPath'] if mode=='asset' else Path(os.environ['RUNNER_TEMP'])/'increment.patch';check(not dest.is_symlink() and (work in dest.resolve().parents if mode=='asset' else True),'unsafe target');dest.parent.mkdir(mode=0o700,parents=True,exist_ok=True);write(dest,raw)
 elif mode=='seal':encrypt(Path(sys.argv[2]),Path(sys.argv[3]),(p/'recipient.pub').read_bytes(),ident)
 else:raise ValueError('unknown mode')
