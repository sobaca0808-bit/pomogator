"""0.4.15 development candidate, based byte-for-byte on the field-tested 0.4.14 ZIP."""
import hashlib, json, os, pathlib, zipfile
sha=lambda b:hashlib.sha256(b).hexdigest()
prior=pathlib.Path('exact-014.zip')
assert sha(prior.read_bytes())=='366930cd429828186d081d88532921dbb9d258e576b62a5ffbd37e1f3f7026fe'
with zipfile.ZipFile(prior) as z:
    assert z.testzip() is None
    names=[i.filename for i in z.infolist() if not i.is_dir()]
    for n in names:
        p=pathlib.PurePosixPath(n)
        assert not p.is_absolute() and '..' not in p.parts and chr(92) not in n and ':' not in n
    assert len(set(n.casefold() for n in names))==len(names)
    old={n:z.read(n) for n in names}
expected={n:d for d,n in (line.split('  ',1) for line in old['SHA256SUMS.txt'].decode('utf-8-sig').splitlines())}
assert set(expected)==set(old)-{'SHA256SUMS.txt'}
assert all(sha(old[n])==d.lower() for n,d in expected.items())
engine_hash='461b46cfc78b16e43cd80d22c2a04f5ccf63c8e8066509241779bdad5109fecc'
assert sha(old['xray-tun.exe'])==engine_hash
assert sha(old['drivers/OpenVPN-2.7.10-I001-amd64.msi'])=='77b20c83628280422ca04d8979ff61e5871592283231b258eec63afd1e8f3bc3'
actual=dict(old)
for n in ('PomogatorVpn.exe','PomogatorVpn.dll','Core.dll'):
    dll=(pathlib.Path('candidate-build')/n).read_bytes()
    assert dll.startswith(b'MZ')
    for marker in ('--tap-install-stand','--ab-ui','--wfp006-stand','TunAbFixture','TapInstallStand','Wfp006Stand','RollbackGate','AbCrashActiveEngine','AB_RUNTIME_FAULT','--proxy-crash','--proxy-lifecycle'):
        assert marker.encode() not in dll and marker.encode('utf-16le') not in dll, 'Test hook included'
    actual[n]=dll
deps=old['PomogatorVpn.deps.json']
assert deps.count(b'PomogatorVpn/0.4.14')>=2
assert b'PomogatorVpn/0.4.15' in (pathlib.Path('candidate-build')/'PomogatorVpn.deps.json').read_bytes()
# Retain the proven self-contained dependency manifest; only the application identity changes.
actual['PomogatorVpn.deps.json']=deps.replace(b'PomogatorVpn/0.4.14',b'PomogatorVpn/0.4.15')
json.loads(actual['PomogatorVpn.deps.json'])
marker='\r\nПОМОГАТОР VPN 0.4.14, кандидат для личных испытаний.'.encode('utf-8')
assert old['START-RU.txt'].count(marker)==1
actual['START-RU.txt']=old['START-RU.txt'].split(marker,1)[0]+(
    '\r\nПОМОГАТОР VPN 0.4.15, кандидат для личных испытаний. '
    'Ядро Xray неизменно. Кнопка восстановления доступна при сохранённой записи; подключение только после проверки. '
    'Диагностический TUN 60 секунд по умолчанию. Снять флажок для длительного испытания только после приёмки. '
    'Защиту оставлять включённой; при запрете или обнаружении остановиться. '
    'Сохранить испытанную 0.4.13. Не запускать до отдельной приёмки конкретного ZIP.\r\n').encode('utf-8')
p=json.loads(old['DELIVERY-PROVENANCE.json'])
assert p['tested_engine_sha256']==engine_hash
p.update(previous_runtime_sha256=sha(prior.read_bytes()),previous_runtime_commit=p.get('build_commit'),
         build_commit=os.environ['GITHUB_SHA'],candidate='0.4.15-recovery',apphost_sha256=sha(actual['PomogatorVpn.exe']),
         tested_engine_sha256=engine_hash,field_10054='0.4.13: not reproduced in one TAP trial; 0.4.15: UNKNOWN',
         package_acceptance='PENDING')
actual['DELIVERY-PROVENANCE.json']=(json.dumps(p,indent=2,ensure_ascii=False)+'\n').encode()
actual['SHA256SUMS.txt']=''.join(f'{sha(v)}  {n}\n' for n,v in sorted(actual.items()) if n!='SHA256SUMS.txt').encode()
changed={n for n in old if old[n]!=actual[n]}
assert changed.issubset({'PomogatorVpn.exe','PomogatorVpn.dll','Core.dll','PomogatorVpn.deps.json','START-RU.txt','DELIVERY-PROVENANCE.json','SHA256SUMS.txt'})
assert {'PomogatorVpn.dll','PomogatorVpn.deps.json','DELIVERY-PROVENANCE.json','SHA256SUMS.txt'}.issubset(changed)
assert set(old)==set(actual)
assert all(old[n]==actual[n] for n in ('xray.exe','xray-tun.exe','wintun.dll','drivers/OpenVPN-2.7.10-I001-amd64.msi'))
stage=pathlib.Path('runtime-stage');stage.mkdir(exist_ok=True)
report=pathlib.Path('delivery-report');report.mkdir(exist_ok=True)
archive=stage/'PomogatorVpn-0.4.15-win-x64.zip'
with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=False) as z:
    for n,v in sorted(actual.items()):z.writestr(n,v)
with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None and len(z.namelist())==len(actual)
    assert all(z.read(n)==v for n,v in actual.items())
info={'sha256':sha(archive.read_bytes()),'bytes':archive.stat().st_size,'files':len(actual),'changes':sorted(changed),'xray_tun_sha256':engine_hash,'filename':archive.name,'apphost_sha256':sha(actual['PomogatorVpn.exe']),'dll_sha256':sha(actual['PomogatorVpn.dll']),'acceptance':'PENDING'}
(report/'runtime-package.json').write_text(json.dumps(info,indent=2),encoding='utf-8')
(stage/'SHA256.txt').write_text(info['sha256']+'  '+archive.name+'\n')
print('RUNTIME_0415',json.dumps(info))
