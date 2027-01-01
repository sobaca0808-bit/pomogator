"""Package only accepted experiment 009 B; no native rebuild, no test hooks, ordinary ZIP."""
import hashlib, json, os, pathlib, zipfile
sha=lambda b:hashlib.sha256(b).hexdigest()
raw=pathlib.Path('exact-0412.zip').read_bytes()
assert sha(raw)=='9050a8fb161388ca6c22ff05455106a1b37ff23a52954f9f0538edaa71e464bf'
with zipfile.ZipFile('exact-0412.zip') as z:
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
assert sha(old['xray-tun.exe'])=='da1fb43d4bf25ea4c768aa930df370fd4b8c0b8722c01eb696cc9d4c172bf310'
engine=pathlib.Path('engine-output/xray-tun.exe').read_bytes()
assert sha(engine)=='461b46cfc78b16e43cd80d22c2a04f5ccf63c8e8066509241779bdad5109fecc'
assert engine.startswith(b'MZ') and engine!=old['xray-tun.exe']
actual=dict(old)
actual['xray-tun.exe']=engine
for n in ('PomogatorVpn.exe','PomogatorVpn.dll','Core.dll'):
    dll=(pathlib.Path('candidate-build')/n).read_bytes()
    assert dll.startswith(b'MZ')
    for marker in ('--tap-install-stand','--ab-ui','--wfp006-stand','TunAbFixture','TapInstallStand','Wfp006Stand','RollbackGate','AbCrashActiveEngine','AB_RUNTIME_FAULT','--proxy-crash','--proxy-lifecycle'):
        assert marker.encode() not in dll and marker.encode('utf-16le') not in dll, 'Test hook included'
    actual[n]=dll
assert b'0.4.12' in old['PomogatorVpn.deps.json']
actual['PomogatorVpn.deps.json']=old['PomogatorVpn.deps.json'].replace(b'PomogatorVpn/0.4.12',b'PomogatorVpn/0.4.13')
assert b'PomogatorVpn/0.4.13' in actual['PomogatorVpn.deps.json']
actual['START-RU.txt']=old['START-RU.txt'].replace(b'0.4.12',b'0.4.13')+(
    '\r\nПОМОГАТОР VPN 0.4.13, кандидат №010, не релиз. Только после отдельного согласования. '
    'Проверены лабораторный VLESS/TAP и восстановление сети. Полевая ошибка 10054 пока не считается исправленной. '
    'Не отключать защиту, не разрешать подозрительные файлы. Сохранить прежнюю версию. '
    'Сначала проверить оба профиля через локальный прокси. TUN — только на одном только что успешно проверенном профиле. Проверить HTTPS с закреплённым IP и по имени, DNS, внешний IP, локальный сервер, отключение и восстановление сети. Сохранить журнал.\r\n').encode('utf-8')
notice=old['XRAY-TUN-NOTICE.txt'].decode('utf-8-sig')
source=pathlib.Path('engine-output/XRAY-TUN-SOURCE-WFP008.zip').read_bytes()
source_url=os.environ['SOURCE_ARTIFACT_URL']
assert source_url=='https://github.com/sobaca0808-bit/pomogator/actions/runs/52397782743/artifacts/18091179461'
assert sha(source)=='b02370346ea85111313b47b595f57782dff33513bbfc99494522d984fedc1f8f'
actual['XRAY-TUN-NOTICE.txt']=(notice+'\r\n0.4.13: exact tested WFP008 engine; decoded source before formatting '+source_url+'; SHA-256 '+sha(source)+'. Build recipe: pinned Go 1.27.3, gofmt over proxy/tun/{tun_windows_wfp,pomogator_windows,wfp004_candidate_windows_test,wfp008_candidate_windows_test}.go; CGO_ENABLED=0 GOOS=windows GOARCH=amd64 GOAMD64=v1; go build -mod=readonly -trimpath -buildvcs=false -ldflags "-X github.com/xtls/xray-core/core.build=PMT-WFP008-candidate -s -w -buildid=" ./main.\r\n').encode('utf-8')
p=json.loads(old['DELIVERY-PROVENANCE.json'])
p.update(previous_runtime_sha256=sha(raw),previous_runtime_commit=p.get('build_commit'),build_commit=os.environ['GITHUB_SHA'],
         changed_managed_assemblies=[n for n in ('PomogatorVpn.dll','Core.dll') if actual[n]!=old[n]],
         source_archive=source_url,source_sha256=sha(source),new_tun_engine_sha256=sha(engine),
         source_patch_reference='6ddca27b628a2bd39c6997da296fc39441f797a0',
         candidate='0.4.13-WFP008-010',apphost_sha256=sha(actual['PomogatorVpn.exe']),tested_engine_sha256=sha(engine),
         functional_acceptance_run=52396986460,functional_acceptance_commit='078cf1a9150eac556a8848c91c783386f1266199',
         field_10054='UNKNOWN')
actual['DELIVERY-PROVENANCE.json']=(json.dumps(p,indent=2,ensure_ascii=False)+'\n').encode()
actual['SHA256SUMS.txt']=''.join(f'{sha(v)}  {n}\n' for n,v in sorted(actual.items()) if n!='SHA256SUMS.txt').encode()
changed={n for n in old if old[n]!=actual[n]}
assert changed.issubset({'xray-tun.exe','PomogatorVpn.exe','PomogatorVpn.dll','Core.dll','PomogatorVpn.deps.json','START-RU.txt','XRAY-TUN-NOTICE.txt','DELIVERY-PROVENANCE.json','SHA256SUMS.txt'})
assert {'xray-tun.exe','PomogatorVpn.exe','PomogatorVpn.dll','PomogatorVpn.deps.json','DELIVERY-PROVENANCE.json','SHA256SUMS.txt'}.issubset(changed)
assert set(old)==set(actual)
assert all(old[n]==actual[n] for n in ('xray.exe','wintun.dll','drivers/OpenVPN-2.7.10-I001-amd64.msi'))
stage=pathlib.Path('runtime-stage');stage.mkdir(exist_ok=True)
report=pathlib.Path('delivery-report');report.mkdir(exist_ok=True)
archive=stage/'PomogatorVpn-0.4.13-win-x64.zip'
with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=False) as z:
    for n,v in sorted(actual.items()):z.writestr(n,v)
with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None and len(z.namelist())==len(actual)
    assert all(z.read(n)==v for n,v in actual.items())
    z.extractall('runtime-expanded')
info={'sha256':sha(archive.read_bytes()),'bytes':archive.stat().st_size,'files':len(actual),'changes':sorted(changed),'xray_tun_sha256':sha(engine),'source_sha256':sha(source),'filename':archive.name}
(report/'runtime-package.json').write_text(json.dumps(info,indent=2),encoding='utf-8')
(stage/'SHA256.txt').write_text(info['sha256']+'  '+archive.name+'\n')
print('RUNTIME_0413',json.dumps(info))
