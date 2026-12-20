import hashlib, io, json, os, pathlib, re, sys, zipfile, stat
base=pathlib.Path('candidate/PomogatorVpn-0.4.8-B-rollback-win-x64.zip')
out=pathlib.Path('runtime-stage');out.mkdir(exist_ok=True)
report=pathlib.Path('delivery-report');report.mkdir(exist_ok=True)
sha=lambda b:hashlib.sha256(b).hexdigest()
raw=base.read_bytes()
assert sha(raw)=='9528bd2d0a456b00834f6ccfae95557ff669aa12636ed0c7f6763366b76e838c'
with zipfile.ZipFile(io.BytesIO(raw)) as z:
    assert z.testzip() is None
    old={i.filename:z.read(i) for i in z.infolist() if not i.is_dir()}
assert len(old)==511
d=json.loads(old['PomogatorVpn.deps.json'])
target=d['targets'][d['runtimeTarget']['name']]
deps=set()
for v in target.values():
    for k in ('runtime','native','resources','runtimeTargets'):
        deps.update(v.get(k,{}))
assert deps<=old.keys() and len(deps)==240
# Keep all runtime satellite libraries, even if they are not enumerated in deps.json.
satellites={k for k in old if re.fullmatch(r'[^/]+/[^/]+\.resources\.dll',k)}
assert len(satellites)==221
extra={'PomogatorVpn.exe','PomogatorVpn.deps.json','PomogatorVpn.runtimeconfig.json','xray.exe','xray-tun.exe','wintun.dll','geoip.dat','geosite.dat','WINTUN-LICENSE.txt','XRAY-LICENSE.txt','XRAY-TUN-NOTICE.txt','B-ROLLBACK-README-RU.txt'}
keep=deps|satellites|extra
assert keep<=old.keys()
actual={k:v for k,v in old.items() if k in keep}
removed=sorted(set(old)-keep)
removed_pe=[k for k in removed if old[k].startswith(b'MZ')]
assert removed_pe==['AckCheck.dll','AckCheck.exe','WindowsProbe.exe']
# Exact corresponding source remains separately available; not part of the executable package.
source=old['XRAY-TUN-SOURCE.zip']
(out/'XRAY-TUN-SOURCE.zip').write_bytes(source)
with zipfile.ZipFile(io.BytesIO(source)) as z:assert z.testzip() is None
source_sha=sha(source)
if '--source-only' in sys.argv:
    print('SOURCE_EXACT_SHA256',source_sha);sys.exit()
source_url=os.environ['SOURCE_ARTIFACT_URL']
assert source_url.startswith('https://github.com/sobaca0808-bit/pomogator/actions/runs/')
notice=actual['XRAY-TUN-NOTICE.txt']
actual['XRAY-TUN-NOTICE.txt']=notice.replace(b'Corresponding source: XRAY-TUN-SOURCE.zip.',('Corresponding source (separate exact archive): '+source_url+'; SHA-256 '+source_sha+'. Reproduction recipe and patches: https://github.com/sobaca0808-bit/pomogator/tree/1f11513743ea5a3dc3054ac33029c0ac6b880f20/windows/vpn/scripts.').encode())
actual['B-ROLLBACK-README-RU.txt']=actual['B-ROLLBACK-README-RU.txt'].replace('внутренний ZIP'.encode(),'ZIP'.encode())
# Manifest and provenance are replaced because the package contents changed.
provenance={'status':'staged runtime validation, not release','client_commit':'1f11513743ea5a3dc3054ac33029c0ac6b880f20','original_inner_sha256':sha(raw),'original_source_sha256':source_sha,'source_archive':source_url,'runtime_deps':len(deps),'runtime_satellites':len(satellites),'removed_nonruntime_pe':removed_pe,'removed_files':removed,'runtime_pe_hashes':{k:sha(v) for k,v in actual.items() if v.startswith(b'MZ')}}
actual['DELIVERY-PROVENANCE.json']=(json.dumps(provenance,indent=2,ensure_ascii=False)+'\n').encode()
actual['SHA256SUMS.txt']=''.join(f'{sha(v)}  {k}\n' for k,v in sorted(actual.items())).encode()
for k,v in actual.items():
    assert not k.lower().endswith(('.zip','.rar','.7z','.tar','.gz','.cab','.xz')) and v[:4] not in (b'PK\x03\x04',b'PK\x05\x06',b'PK\x07\x08')
    if v.startswith(b'MZ'):assert v==old[k]
archive=out/'PomogatorVpn-0.4.8-B-runtime-win-x64.zip'
with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=False) as z:
    for k,v in sorted(actual.items()):
        zi=zipfile.ZipInfo(k,(2026,12,20,0,0,0));zi.compress_type=zipfile.ZIP_DEFLATED;zi.create_system=0
        z.writestr(zi,v)
with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None and len(z.namelist())==len(actual)
    assert all(z.read(k)==v for k,v in actual.items())
    assert len({k.casefold() for k in actual})==len(actual)
    expanded=pathlib.Path('runtime-expanded')
    z.extractall(expanded)
    assert len(list(p for p in expanded.rglob('*') if p.is_file()))==len(actual)
summary={'sha256':sha(archive.read_bytes()),'bytes':archive.stat().st_size,'files':len(actual),'pe':sum(v.startswith(b'MZ') for v in actual.values()),'removed':removed,'removed_pe':removed_pe,'source_sha256':source_sha,'source_url':source_url}
(report/'runtime-package.json').write_text(json.dumps(summary,indent=2),encoding='utf-8')
print('RUNTIME_PACKAGE',json.dumps(summary,ensure_ascii=False))
