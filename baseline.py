"""Public feed schema. Deployment inventory stays outside this repository."""
import hashlib
import ipaddress
import json
import re
PRIVATE=['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.0.0.0/24','192.168.0.0/16','198.18.0.0/15','224.0.0.0/4','240.0.0.0/4','::/0']
def require(ok, label):
 if not ok: raise RuntimeError(label)
def sha(b): return hashlib.sha256(b).hexdigest()
def enc(o): return (json.dumps(o,indent=2,ensure_ascii=True)+'\n').encode()
def policy(p):
 require(set(p)=={'direct_domains','fi_domains','direct_ipv4','fi_ipv4'},'POLICY_FIELDS')
 for k,v in p.items():
  require(isinstance(v,list) and len(v)<=100000 and all(isinstance(x,str) for x in v),'POLICY_LIST')
  require(len(set(v))==len(v),'POLICY_DUPLICATE')
  for x in v:
   if k.endswith('domains'): validate_domain(x)
   else:
    n=ipaddress.IPv4Network(x,strict=True); require(n.is_global and not any(n.overlaps(y) for y in PRIVATE4),'IP_NOT_PUBLIC')
 require(not set(p['direct_domains'])&set(p['fi_domains']),'DOMAIN_OVERLAP')
 a=sorted((int(n.network_address),int(n.broadcast_address)) for n in map(ipaddress.IPv4Network,p['direct_ipv4']))
 b=sorted((int(n.network_address),int(n.broadcast_address)) for n in map(ipaddress.IPv4Network,p['fi_ipv4']))
 i=j=0
 while i<len(a) and j<len(b):
  require(a[i][1]<b[j][0] or b[j][1]<a[i][0],'IP_OVERLAP')
  if a[i][1]<b[j][1]: i+=1
  else: j+=1
 require('api.ipify.org' in p['fi_domains'] and {'yandex.ru','www.yandex.ru','api64.ipify.org'}<=set(p['direct_domains']),'PILOT_CONTROLS_MISSING')
 return p


PRIVATE4=tuple(ipaddress.IPv4Network(n) for n in PRIVATE if ':' not in n)


def validate_domain(x):
 require(re.fullmatch(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',(x[5:] if x.startswith('full:') else x)) is not None,'DOMAIN_INVALID')


