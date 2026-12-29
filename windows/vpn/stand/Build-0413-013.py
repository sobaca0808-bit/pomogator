"""Build the personal-test candidate from exact 010 runtime and verified 012 application source.
No network/core rebuild and no protection changes.  Acceptance is a separate job."""
import hashlib, json, os, pathlib, zipfile
sha=lambda b:hashlib.sha256(b).hexdigest()
prior=pathlib.Path('exact-010.zip')
assert sha(prior.read_bytes())=='ab7e884905f3e5cfcf3efccc11e029da25d6e1c87c1046c67d1f7afd0a116f68'
with zipfile.ZipFile(prior) as z:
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
assert b'PomogatorVpn/0.4.13' in old['PomogatorVpn.deps.json']
assert b'PomogatorVpn/0.4.13' in (pathlib.Path('candidate-build')/'PomogatorVpn.deps.json').read_bytes()
marker='\r\nПОМОГАТОР VPN 0.4.13, кандидат №010'.encode('utf-8')
assert old['START-RU.txt'].count(marker)==1
actual['START-RU.txt']=old['START-RU.txt'].split(marker,1)[0]+(
    '\r\nПОМОГАТОР VPN 0.4.13, кандидат №013 для личных испытаний (не подписанный коммерческий релиз). '
    'Исправлена обработка устаревшей записи восстановления TUN (№012). Ядро №008 неизменно. '
    'Функциональная приёмка на ПК Эдварда ещё не проведена. Использовать только после итоговой приёмки конкретного ZIP. '
    'Не отключать защиту, не добавлять исключения, при блокировке или обнаружении угрозы остановиться. '
    'Хеши и происхождение сверить до запуска. Сохранить предыдущую сборку.\r\n').encode('utf-8')
p=json.loads(old['DELIVERY-PROVENANCE.json'])
assert p['tested_engine_sha256']==engine_hash
p.update(previous_runtime_sha256=sha(prior.read_bytes()),previous_runtime_commit=p.get('build_commit'),build_commit=os.environ['GITHUB_SHA'],
         recovery_acceptance_run=52404525053,recovery_acceptance_commit='d411b06935bd4af8bafb3fc294c81da52a2b814f',
         candidate='0.4.13-WFP008-013',apphost_sha256=sha(actual['PomogatorVpn.exe']),tested_engine_sha256=engine_hash,
         changed_managed_assemblies=[n for n in ('PomogatorVpn.dll','Core.dll') if actual[n]!=old[n]],field_10054='UNKNOWN')
actual['DELIVERY-PROVENANCE.json']=(json.dumps(p,indent=2,ensure_ascii=False)+'\n').encode()
actual['SHA256SUMS.txt']=''.join(f'{sha(v)}  {n}\n' for n,v in sorted(actual.items()) if n!='SHA256SUMS.txt').encode()
changed={n for n in old if old[n]!=actual[n]}
assert changed.issubset({'PomogatorVpn.exe','PomogatorVpn.dll','Core.dll','START-RU.txt','DELIVERY-PROVENANCE.json','SHA256SUMS.txt'})
assert {'PomogatorVpn.dll','DELIVERY-PROVENANCE.json','SHA256SUMS.txt'}.issubset(changed)
assert set(old)==set(actual)
assert all(old[n]==actual[n] for n in ('xray.exe','xray-tun.exe','wintun.dll','drivers/OpenVPN-2.7.10-I001-amd64.msi'))
stage=pathlib.Path('runtime-stage');stage.mkdir(exist_ok=True)
report=pathlib.Path('delivery-report');report.mkdir(exist_ok=True)
archive=stage/'PomogatorVpn-0.4.13-win-x64.zip'
with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=False) as z:
    for n,v in sorted(actual.items()):z.writestr(n,v)
with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None and len(z.namelist())==len(actual)
    assert all(z.read(n)==v for n,v in actual.items())
info={'sha256':sha(archive.read_bytes()),'bytes':archive.stat().st_size,'files':len(actual),'changes':sorted(changed),'xray_tun_sha256':engine_hash,'source_sha256':p['source_sha256'],'filename':archive.name,'apphost_sha256':sha(actual['PomogatorVpn.exe']),'dll_sha256':sha(actual['PomogatorVpn.dll'])}
(report/'runtime-package.json').write_text(json.dumps(info,indent=2),encoding='utf-8')
(stage/'SHA256.txt').write_text(info['sha256']+'  '+archive.name+'\n')
print('RUNTIME_0413_013',json.dumps(info))
