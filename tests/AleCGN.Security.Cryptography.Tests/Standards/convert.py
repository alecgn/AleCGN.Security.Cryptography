"""Generates vectors.tsv.gz from the official test vectors.

    python convert.py <wycheproof folder> <ACVP-Server folder> <output file> [--all]

Sources: https://github.com/C2SP/wycheproof (Apache License 2.0) and https://github.com/usnistgov/ACVP-Server.
Each line has, separated by tabs: source file, operation, parameter, expected result (valid, invalid or acceptable) and the
fields of the operation, in hexadecimal. "@n" repeats the n-th long field. Vectors that depend on features that the library
does not offer (empty contents, truncated tags, other nonce sizes, labels, contexts) are skipped.
By default, similar vectors (same file, expected result and flags) are limited, to keep the file small; --all keeps everything.
"""
import json,glob,os,re,gzip,base64,collections,sys
W=os.path.join(sys.argv[1],'testvectors_v1','').replace('\\','/'); ACVP=os.path.join(sys.argv[2],'gen-val','json-files'); LIMIT=10**9 if '--all' in sys.argv else 12; out=[]; similar=collections.Counter(); skipped=collections.Counter(); H={'SHA-1':'SHA1','SHA-256':'SHA256','SHA-384':'SHA384','SHA-512':'SHA512','SHA3-256':'SHA3_256','SHA3-384':'SHA3_384','SHA3-512':'SHA3_512'}
def load(f): return json.load(open(f,encoding='utf-8'))
def tests(f):
    global flags
    for g in load(W+f+'.json')['testGroups']:
        for t in g['tests']: flags=tuple(t.get('flags',[])); yield g,t
def add(src,op,param,res,*f):
    similar[(src,res,flags)]+=1
    if similar[(src,res,flags)]>LIMIT: skipped['similar to others']+=1; return
    assert all('\t' not in str(x) and '\n' not in str(x) for x in f); out.append('\t'.join([src,op,str(param),res,*map(str,f)]))
def der(tag,*c): b=b''.join(c); l=len(b); return bytes([tag])+(bytes([l]) if l<128 else (lambda x:bytes([128+len(x)])+x)(l.to_bytes((l.bit_length()+7)//8,'big')))+b
def oid(s):
    p=[int(x) for x in s.split('.')]; o=[p[0]*40+p[1]]+p[2:]; r=b''
    for v in o:
        e=[v&127]; v>>=7
        while v: e.append(v&127|128); v>>=7
        r+=bytes(e[::-1])
    return der(6,r)
def spki(o,pk): return der(0x30,der(0x30,oid(o)),der(3,b'\0',pk)).hex()
def pkcs8(o,inner): return der(0x30,der(2,b'\0'),der(0x30,oid(o)),der(4,inner)).hex()
pem=lambda s: base64.b64decode(''.join(l for l in s.split('\n') if '-----' not in l)).hex()
hx=bytes.fromhex; names=sorted(os.path.basename(p)[:-5] for p in glob.glob(W+'*.json'))
def skip(why): skipped[why]+=1
for f in('aes_gcm_test','chacha20_poly1305_test','xchacha20_poly1305_test','a128cbc_hs256_test','a192cbc_hs384_test','a256cbc_hs512_test'):
    op={'aes':'AES-GCM','cha':'ChaCha20-Poly1305','xch':'XChaCha20-Poly1305'}.get(f[:3],'AES-CBC-HMAC'); iv={'AES-GCM':96,'ChaCha20-Poly1305':96,'XChaCha20-Poly1305':192,'AES-CBC-HMAC':128}[op]
    for g,t in tests(f):
        if g['ivSize']!=iv and t['result']!='invalid': skip('AEAD: nonce size not used by the library'); continue
        if not t['ct'] or (op!='AES-CBC-HMAC' and not t['msg']): skip('empty content'); continue
        if not t['msg']: skip('empty content'); continue
        add(f,op,len(t['key'])*4,t['result'],t['key'],t['iv'],t['aad'],t['ct'],t['tag'],t['msg'])
for h,n in(('sha1','SHA1'),('sha256','SHA256'),('sha384','SHA384'),('sha512','SHA512'),('sha3_256','SHA3_256'),('sha3_384','SHA3_384'),('sha3_512','SHA3_512')):
    full={'1':160,'256':256,'384':384,'512':512}[re.search(r'\d+$',h)[0]]
    for g,t in tests(f'hmac_{h}_test'):
        if g['tagSize']!=full: skip('HMAC: truncated tag'); continue
        if not t['msg'] or not t['key']: skip('empty content'); continue
        add(f'hmac_{h}_test','HMAC',n,t['result'],t['key'],t['msg'],t['tag'])
    if h.startswith('sha3'): continue
    for g,t in tests(f'hkdf_{h}_test'): add(f'hkdf_{h}_test','HKDF',n,t['result'],t['ikm'],t['salt'],t['info'],t['size'],t['okm'])
    for g,t in tests(f'pbkdf2_hmac{h}_test'):
        if not t['password'] or not t['salt']: skip('empty content'); continue
        add(f'pbkdf2_hmac{h}_test','PBKDF2','HMAC'+n,t['result'],t['password'],t['salt'],t['iterationCount'],t['dk'])
for f in names:
    if re.match(r'rsa_oaep_',f):
        for g,t in tests(f):
            if g['sha'] not in H or g['mgfSha']!=g['sha']: skip('RSA-OAEP: hash combination not offered'); continue
            if t['label']: skip('RSA-OAEP: label'); continue
            add(f,'RSA-OAEP',H[g['sha']],t['result'],g['privateKeyPkcs8'],t['ct'],t['msg'])
    elif re.match(r'rsa_pss_\d+_sha\d+_mgf1_\d+_test|rsa_pss_misc_test',f):
        for g,t in tests(f):
            if g['sha'] not in H or g['mgfSha']!=g['sha'] or g['sLen']!={'SHA-1':20,'SHA-256':32,'SHA-384':48,'SHA-512':64}.get(g['sha']): skip('RSA-PSS: hash or salt combination not offered'); continue
            if not t['msg']: skip('empty content'); continue
            add(f,'RSA-PSS',H[g['sha']],t['result'],g['publicKeyDer'],t['msg'],t['sig'])
    elif re.match(r'rsa_signature_(2048|3072|4096)',f) or ('--all' in sys.argv and re.match(r'rsa_signature_',f)):
        for g,t in tests(f):
            if g['sha'] not in H: skip('RSA PKCS#1: hash not offered'); continue
            if not t['msg']: skip('empty content'); continue
            add(f,'RSA-PKCS1',H[g['sha']],t['result'],g['publicKeyDer'],t['msg'],t['sig'])
    elif re.match(r'ecdsa_secp(256r1|384r1|521r1|256k1)_sha(256|384|512|3_256|3_384|3_512)_test',f):
        for g,t in tests(f):
            if not t['msg']: skip('empty content'); continue
            add(f,'ECDSA',H[g['sha']],t['result'],g['publicKeyDer'],t['msg'],t['sig'])
for g,t in tests('ed25519_test'):
    if not t['msg']: skip('empty content'); continue
    add('ed25519_test','Ed25519','-',t['result'],g['publicKeyDer'],t['msg'],t['sig'])
for f in('ecdh_secp256r1_pem_test','ecdh_secp384r1_pem_test','ecdh_secp521r1_pem_test','x25519_pem_test'):
    for g,t in tests(f):
        try: a,b=pem(t['private']),pem(t['public'])
        except Exception: skip('ECDH: PEM cannot be converted'); continue
        add(f,'X25519' if f[0]=='x' else 'ECDH','-',t['result'],a,b,t['shared'])
for g,t in tests('ecdh_secp256k1_test'):
    d=hx(t['private'].zfill(len(t['private'])+len(t['private'])%2)).lstrip(b'\0').rjust(32,b'\0')
    add('ecdh_secp256k1_test','ECDH','-',t['result'],der(0x30,der(2,b'\0'),der(0x30,oid('1.2.840.10045.2.1'),oid('1.3.132.0.10')),der(4,der(0x30,der(2,b'\1'),der(4,d)))).hex(),t['public'],t['shared'])
KO={512:1,768:2,1024:3}
for n in KO:
    o=f'2.16.840.1.101.3.4.4.{KO[n]}'
    for g,t in tests(f'mlkem_{n}_test'): add(f'mlkem_{n}_test','ML-KEM-decapsulate',n,t['result'],pkcs8(o,der(0x80,hx(t['seed']))),t['c'],t.get('K',''))
    for g,t in tests(f'mlkem_{n}_semi_expanded_decaps_test'): add(f'mlkem_{n}_semi_expanded_decaps_test','ML-KEM-decapsulate',n,t['result'],pkcs8(o,der(4,hx(t['dk']))),t['c'],t.get('K',''))
    for g,t in tests(f'mlkem_{n}_encaps_test'): add(f'mlkem_{n}_encaps_test','ML-KEM-encapsulate',n,t['result'],spki(o,hx(t['ek'])))
DO={44:17,65:18,87:19}
for n in DO:
    for g,t in tests(f'mldsa_{n}_verify_test'):
        if t.get('ctx'): skip('ML-DSA/SLH-DSA: context'); continue
        if not t['msg']: skip('empty content'); continue
        add(f'mldsa_{n}_verify_test','ML-DSA',n,t['result'],spki(f'2.16.840.1.101.3.4.3.{DO[n]}',hx(g['publicKey'])),t['msg'],t['sig'])
SL=[f'{h}-{n}{v}' for h in('SHA2','SHAKE') for n in(128,192,256) for v in 'sf']
for f,op in(('ML-DSA-sigVer-FIPS204','ML-DSA'),('SLH-DSA-sigVer-FIPS205','SLH-DSA')):
    flags=()
    for g in load(os.path.join(ACVP,f,'internalProjection.json'))['testGroups']:
        for t in g['tests']:
            if g['signatureInterface']!='external' or g['preHash']!='pure': skip('ACVP: internal or pre-hash interface'); continue
            if t.get('context'): skip('ML-DSA/SLH-DSA: context'); continue
            ps=g['parameterSet'].replace(op+'-',''); i=DO[int(ps)] if op=='ML-DSA' else 20+[f'{h}-{n}{v}' for h in('SHA2','SHAKE') for n in(128,192,256) for v in 'sf'].index(ps)
            add('ACVP '+g['parameterSet'],op,ps if op=='ML-DSA' else SL.index(ps),'valid' if t['testPassed'] else 'invalid',spki(f'2.16.840.1.101.3.4.3.{i}',hx(t['pk'])),t['message'].lower(),t['signature'].lower())
index={}; lines=[]
for line in out:
    c=line.split('\t')
    for i in range(4,len(c)):
        if len(c[i])>=128:
            if c[i] in index: c[i]='@%d'%index[c[i]]
            else: index[c[i]]=len(index)
    lines.append('\t'.join(c))
with open(sys.argv[3],'wb') as f: f.write(gzip.compress('\n'.join(lines).encode(),9,mtime=0))
print(len(out),'vectors,',os.path.getsize(sys.argv[3]),'bytes'); print('skipped:',dict(skipped)); print(dict(collections.Counter(l.split('\t')[1] for l in out)))
