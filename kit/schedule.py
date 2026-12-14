"""Admin schedule generated on the operator after the package freeze."""
import hashlib,json,re,secrets,sys,os
from pathlib import Path
def generate(plan,run):
    if not re.fullmatch('sad-[a-f0-9]{14}',run):raise ValueError('run id')
    digest=hashlib.sha256(plan).hexdigest()
    if digest!='ad1fa0ea931d1e7032d07b465b49f551315d51982fdc85887a31c443e4de4825':raise ValueError('plan')
    rng=secrets.SystemRandom()
    p=json.loads(plan)
    low,high=p['pause_levels_ns']
    worlds=[]
    first=set(rng.sample(range(4),2))
    masked_high={rng.choice(sorted(first)),rng.choice(sorted(set(range(4))-first))}
    open_high=set(rng.sample(range(4),2))
    for i,w in enumerate(p['worlds']):
        switches=set(rng.sample(range(6),3))
        gap=p['initial_pause_ns']
        gaps=[]
        for j in range(6):
            if j in switches:gap=high if gap==low else low
            gaps.append(gap)
        probes=[]
        for j,c in enumerate(w['genesis']):
            mask=(j==0)==(i in first)
            level=high if i in (masked_high if mask else open_high) else low
            probes.append(dict(id=c['id'],masked=mask,pause_ns=level))
        worlds.append(dict(id=w['id'],pauses_ns=gaps,genesis=probes))
    s=dict(schema='subnetadaptive-schedule/1',run_id=run,problem_sha256=digest,nonce=secrets.token_hex(32),worlds=worlds)
    return (json.dumps(s,sort_keys=True,separators=(',',':'))+'\n').encode()
if __name__=='__main__':
    os.umask(0o077)
    raw=generate(Path(sys.argv[1]).read_bytes(),sys.argv[2])
    with Path(sys.argv[3]).open('xb') as f:
        f.write(raw);f.flush();os.fsync(f.fileno())
    print(hashlib.sha256(raw).hexdigest())
