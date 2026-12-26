"""Repackage the accepted exact 0.4.11 artifact; change only managed proxy code and version metadata."""
import hashlib, json, os, pathlib, sys, zipfile
base=pathlib.Path('base-0411.zip')
sha=lambda b:hashlib.sha256(b).hexdigest()
raw=base.read_bytes()
assert sha(raw)=='eb366a2b1dc343192680c08b3d5918a0afeb8050b533955c96099fff64ba07a6','Wrong 0.4.11 artifact digest'
with zipfile.ZipFile(base) as z:
    assert z.testzip() is None
    names=[i.filename for i in z.infolist() if not i.is_dir()]
    for n in names:
        p=pathlib.PurePosixPath(n)
        assert not p.is_absolute() and '..' not in p.parts and '\\' not in n and ':' not in n
    assert len(set(n.casefold() for n in names))==len(names)
    old={n:z.read(n) for n in names}
expected={n:d for d,n in (line.split('  ',1) for line in old['SHA256SUMS.txt'].decode('utf-8-sig').splitlines())}
assert set(expected)==set(old)-{'SHA256SUMS.txt'}
assert all(sha(old[n])==d.lower() for n,d in expected.items())
assert json.loads(old['DELIVERY-PROVENANCE.json'])['build_commit']=='27b3b24519439bb21504e1e5c2d885b56eea9958'
actual=dict(old)
for n in ('PomogatorVpn.dll','Core.dll'):
    dll=(pathlib.Path('candidate-build')/n).read_bytes()
    assert dll.startswith(b'MZ') and dll!=old[n]
    for marker in ('--tap-install-stand','--ab-ui','TunAbFixture','TapInstallStand','RollbackGate','--proxy-crash','--proxy-lifecycle'):
        assert marker.encode() not in dll and marker.encode('utf-16le') not in dll, 'Test hook included'
    actual[n]=dll
deps=old['PomogatorVpn.deps.json']
assert b'PomogatorVpn/0.4.11' in deps
actual['PomogatorVpn.deps.json']=deps.replace(b'PomogatorVpn/0.4.11',b'PomogatorVpn/0.4.12')
actual['START-RU.txt']=old['START-RU.txt'].replace(b'0.4.11',b'0.4.12')+(
    '\r\nПрокси: запуск окна ничего не восстанавливает. Если осталась запись, нажмите «Восстановить прокси» и подтвердите проверку, затем подключайтесь отдельно. '
    'При несовпадении настроек запись сохраняется; не меняйте защиту или сеть наугад.\r\n'
).encode('utf-8')
provenance=json.loads(old['DELIVERY-PROVENANCE.json'])
provenance.update(previous_runtime_sha256=sha(raw),previous_runtime_commit=provenance['build_commit'],
                  build_commit=os.environ['GITHUB_SHA'],changed_managed_assemblies=['PomogatorVpn.dll','Core.dll'])
actual['DELIVERY-PROVENANCE.json']=(json.dumps(provenance,indent=2,ensure_ascii=False)+'\n').encode()
actual['SHA256SUMS.txt']=''.join(f'{sha(v)}  {n}\n' for n,v in sorted(actual.items()) if n!='SHA256SUMS.txt').encode()
changed={n for n in old if old[n]!=actual[n]}
assert changed=={'PomogatorVpn.dll','Core.dll','PomogatorVpn.deps.json','START-RU.txt','DELIVERY-PROVENANCE.json','SHA256SUMS.txt'}
assert set(old)==set(actual)
assert all(old[n]==actual[n] for n in ('xray.exe','xray-tun.exe','wintun.dll','PomogatorVpn.exe','WindowsProbe.exe','drivers/OpenVPN-2.7.10-I001-amd64.msi'))
stage=pathlib.Path('runtime-stage'); stage.mkdir(exist_ok=True)
report=pathlib.Path('delivery-report');report.mkdir(exist_ok=True)
archive=stage/'PomogatorVpn-0.4.12-win-x64.zip'
with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=False) as z:
    for n,v in sorted(actual.items()):z.writestr(n,v)
with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None and len(z.namelist())==len(actual)
    assert all(z.read(n)==v for n,v in actual.items())
    z.extractall('runtime-expanded')
info={'sha256':sha(archive.read_bytes()),'bytes':archive.stat().st_size,'files':len(actual),'changes':sorted(changed),'unchanged_xray_tun_sha256':sha(actual['xray-tun.exe'])}
(report/'runtime-package.json').write_text(json.dumps(info,indent=2),encoding='utf-8')
(stage/'SHA256.txt').write_text(info['sha256']+'  '+archive.name+'\n')
print('RUNTIME_0412',json.dumps(info))
