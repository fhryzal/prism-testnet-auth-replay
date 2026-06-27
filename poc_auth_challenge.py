#!/usr/bin/env python3
"""
Prism testnet ApiAuth challenge-response analysis.

Flow: GetChallenge(accountId, network) -> numeric challenge.
      client signs keccak256(str(challenge)); VerifyChallenge(sig, payload, {accountId, network}).
      public_key is NOT sent; server resolves the account's key via mirror node.

This probe tests, WITHOUT any private key (no real account touched):
  1. Is GetChallenge callable unauth for an arbitrary accountId? (it must be, pre-login)
  2. Is the challenge deterministic (same per account) or fresh/random each call?
  3. Is it predictable (timestamp / sequential across accounts)?
  4. network field validation (chain-confusion surface).
  5. VerifyChallenge error taxonomy: does a never-issued challenge with garbage sig
     return "challenge not found/expired" (server tracks challenges) or jump straight
     to "invalid signature" (no server-side challenge tracking -> replay surface)?
"""
import base64, struct, requests, re, time

BASE="https://testnet.prism.market"
def _len(n):
    o=b""
    while True:
        x=n&0x7f;n>>=7;o+=bytes([x|(0x80 if n else 0)])
        if not n:break
    return o
def fstr(no,s):
    b=s.encode() if isinstance(s,str) else s
    return bytes([(no<<3)|2])+_len(len(b))+b
def frame(m): return base64.b64encode(b"\x00"+struct.pack(">I",len(m))+m).decode()
def call(svc,method,msg):
    h={"Content-Type":"application/grpc-web-text","X-Grpc-Web":"1","Accept":"application/grpc-web-text"}
    r=requests.post(f"{BASE}/api.{svc}/{method}",headers=h,data=frame(msg),timeout=20)
    st=r.headers.get("grpc-status");gm=r.headers.get("grpc-message","")
    try: body=base64.b64decode(r.content)
    except Exception: body=r.content
    return st,gm,body

def get_challenge(acct, net="testnet"):
    # ChallengeRequest: 1=account_id, 2=network
    msg=fstr(1,acct)+fstr(2,net)
    st,gm,body=call("ApiAuth","GetChallenge",msg)
    # StdResponse.message is a string field; extract printable number
    txt=re.sub(rb'[^\x20-\x7e]',b' ',body).decode(errors='replace')
    num=re.findall(r'\d{4,}', txt)
    return st,gm,(num[0] if num else None),txt.strip()[:120]

# A real, existing testnet account observed in comments
REAL_ACCT="0.0.5852902"

print("=== 1. GetChallenge unauth, real account, 3x (determinism check) ===")
seen=[]
for i in range(3):
    st,gm,num,txt = get_challenge(REAL_ACCT)
    print(f"  call{i}: status={st} challenge={num} raw={txt[:60]!r}")
    seen.append(num)
    time.sleep(0.4)
print(f"  -> deterministic? {len(set(seen))==1}  values={seen}\n")

print("=== 2. GetChallenge for several different accounts (predictability/sequence) ===")
accts=["0.0.5852902","0.0.6781806","0.0.8050807","0.0.9311806","0.0.99999999","0.0.2"]
vals={}
for a in accts:
    st,gm,num,txt = get_challenge(a)
    vals[a]=num
    print(f"  {a:14s}: status={st} challenge={num} {('('+gm[:40]+')') if gm else ''}")
print()

print("=== 3. network field validation (chain confusion) ===")
for net in ["testnet","mainnet","previewnet","ethereum","' OR 1=1","TESTNET",""]:
    st,gm,num,txt = get_challenge(REAL_ACCT, net)
    print(f"  net={net!r:14s}: status={st} challenge={num} {gm[:50]}")
print()

print("=== 4. VerifyChallenge with never-issued challenge + garbage sig (tracking check) ===")
fake_sig=base64.b64encode(b"\x22"*64).decode()
never="123456789012345678"   # a challenge value the server never issued
# VerifyChallengeRequest: 1=challenge_response_base64, 2=payload, 3=challenge_request{1=acct,2=net}
cr=fstr(1,REAL_ACCT)+fstr(2,"testnet")
msg=fstr(1,fake_sig)+fstr(2,never)+(bytes([(3<<3)|2])+_len(len(cr))+cr)
st,gm,body=call("ApiAuth","VerifyChallenge",msg)
print(f"  status={st} msg={gm[:130]}")
