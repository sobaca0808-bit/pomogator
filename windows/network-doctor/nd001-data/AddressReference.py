"""ND-001 A10 pure reference for session address identity. Synthetic inputs only."""
import ipaddress,hmac,hashlib,re

def address_id(value:str,key:bytes)->str:
    if not value:return 'UNKNOWN'
    parts=value.split('/')
    if len(parts)>2 or (len(parts)==2 and not re.fullmatch(r'[0-9]{1,3}',parts[1])):return 'UNKNOWN'
    s=parts[0];scope=0
    if '%' in s:
        a,sep,z=s.rpartition('%')
        if '%' in a or not re.fullmatch(r'[0-9]{1,10}',z) or int(z)>0xffffffff:return 'UNKNOWN'
        s=a;scope=int(z)
    try:ip=ipaddress.ip_address(s)
    except ValueError:return 'UNKNOWN'
    family=ip.version
    if family==4 and ('%' in parts[0] or str(ip)!=s):return 'UNKNOWN'
    prefix=''
    if len(parts)==2:
        n=int(parts[1]);
        if n>ip.max_prefixlen:return 'UNKNOWN'
        prefix='/'+str(n)
    if ip.is_unspecified and scope==0:return 'ANY'+str(family)+prefix
    if len(key)!=32:return 'UNKNOWN'
    payload=bytes([family])+ip.packed+(scope.to_bytes(8,'little') if family==6 else b'')
    digest=hmac.new(key,payload,hashlib.sha256).hexdigest()[:20].upper()
    return ('LOOPBACK' if ip.is_loopback else 'IP')+str(family)+'_'+digest+prefix

def main():
    key=bytes(range(32));other=bytes(reversed(range(32)))
    f=lambda s:address_id(s,key)
    checks=[
      ('same-key-stable',f('192.0.2.1')==f('192.0.2.1')),
      ('different-key',f('192.0.2.1')!=address_id('192.0.2.1',other)),
      ('v4-v6-family',f('192.0.2.1')!=f('::ffff:192.0.2.1')),
      ('v4-specific',f('192.0.2.1')!=f('192.0.2.2')),
      ('ipv6-equivalent',f('2001:db8::1')==f('2001:0DB8:0:0:0:0:0:1')),
      ('scope-distinct',f('fe80::1%12')!=f('fe80::1%13')),
      ('scope-equivalent',f('fe80:0:0:0::1%12')==f('fe80::1%12')),
      ('scope-absent-zero',f('fe80::1')==f('fe80::1%0')),
      ('scope-invalid-name',f('fe80::1%test')=='UNKNOWN'),
      ('scope-invalid-range',f('fe80::1%4294967296')=='UNKNOWN'),
      ('scope-v4-invalid',f('192.0.2.1%12')=='UNKNOWN'),
      ('loopback-v4-distinct',f('127.0.0.1')!=f('127.0.0.2')),
      ('loopback-family',f('127.0.0.1').startswith('LOOPBACK4_') and f('::1').startswith('LOOPBACK6_')),
      ('unspecified-versus-scoped',f('::')=='ANY6' and f('::%1')!='ANY6'),
      ('any-family',f('0.0.0.0/0')=='ANY4/0' and f('::/0')=='ANY6/0'),
      ('prefix-canonical',f('192.0.2.1/024')==f('192.0.2.1/24')),
      ('prefix-distinct',f('192.0.2.1/24')!=f('192.0.2.1/32')),
      ('prefix-v4-invalid',f('192.0.2.1/33')=='UNKNOWN'),
      ('prefix-v6-invalid',f('2001:db8::1/129')=='UNKNOWN'),
      ('prefix-negative',f('192.0.2.1/-1')=='UNKNOWN'),
      ('invalid-v4-noncanonical',f('127.1')=='UNKNOWN' and f('192.000.2.1')=='UNKNOWN'),
      ('invalid-url',f('https://example.invalid')=='UNKNOWN'),
      ('privacy-no-raw',all(x not in f(x) for x in ('192.0.2.1','2001:db8::123','fe80::abcd%12'))),
      ('invalid-key',address_id('192.0.2.1',b'bad')=='UNKNOWN'),
    ]
    for id,ok in checks:
        assert ok,id
        print('PASS',id)
    print(f'ADDRESS_REFERENCE_PASS {len(checks)}/{len(checks)}; no .NET or target-script execution')
if __name__=='__main__':main()
