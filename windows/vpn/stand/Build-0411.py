import hashlib, json, os, pathlib, sys, zipfile
base=pathlib.Path('base-0410.zip')
sha=lambda b:hashlib.sha256(b).hexdigest()
raw=base.read_bytes()
assert sha(raw)=='3132957ccb44a0ceedec813c362eba50c7f41508ccf6c4a87ff9ecad3b07bc6e','Wrong baseline'
with zipfile.ZipFile(base) as z:
    assert z.testzip() is None
    names=[i.filename for i in z.infolist() if not i.is_dir()]
    for n in names:
        p=pathlib.PurePosixPath(n)
        assert not p.is_absolute() and '..' not in p.parts and '\\' not in n and ':' not in n
    assert len(set(n.casefold() for n in names))==len(names)
    old={n:z.read(n) for n in names}
    assert len(old)==478
    expected={n:d for d,n in (line.split('  ',1) for line in old['SHA256SUMS.txt'].decode('utf-8-sig').splitlines())}
    assert set(expected)==set(old)-{'SHA256SUMS.txt'}
    assert all(sha(old[n])==d.lower() for n,d in expected.items())
    print('BASE_0410_VERIFIED',sha(raw),'native',sha(old['xray-tun.exe']),'files',len(old))
    if '--base' in sys.argv:
        z.extractall('base-kit')
        sys.exit()
msi=pathlib.Path('driver-download/OpenVPN-2.7.10-I001-amd64.msi').read_bytes()
assert sha(msi)=='77b20c83628280422ca04d8979ff61e5871592283231b258eec63afd1e8f3bc3'
actual=dict(old)
dll=(pathlib.Path('candidate-build')/'PomogatorVpn.dll').read_bytes()
assert dll.startswith(b'MZ') and dll!=old['PomogatorVpn.dll']
for marker in ('--tap-install-stand','--ab-ui','TunAbFixture','TapInstallStand','RollbackGate'):
    assert marker.encode() not in dll and marker.encode('utf-16le') not in dll, 'Test hook included'
actual['PomogatorVpn.dll']=dll
actual['PomogatorVpn.deps.json']=old['PomogatorVpn.deps.json'].replace(b'PomogatorVpn/0.4.10',b'PomogatorVpn/0.4.11')
actual['drivers/OpenVPN-2.7.10-I001-amd64.msi']=msi
actual['START-RU.txt']=('ПОМОГАТОР VPN 0.4.11 — TAP-Windows6 / Wintun, Windows x64\r\n'
    'Полностью распакуйте ZIP в новую папку. Откройте PomogatorVpn.exe.\r\n'
    'При выборе TAP программа проверит установленный драйвер. Если он отсутствует, предложит установку официального подписанного OpenVPN MSI из папки drivers. '
    'Подтвердите установку только при согласии и штатном запросе Windows. Драйвер и необходимый компонент OpenVPN с его службой остаются установленными после отключения VPN. '
    'Без согласия TUN не запускается. Не отключайте защиту и не игнорируйте предупреждения безопасности.\r\n'
    'Wintun остаётся резервом в настройках. Сетевой механизм соответствует 0.4.10. '
    'Если Windows требует перезагрузку, завершите программу и перезагрузите компьютер перед следующим подключением.\r\n'
    'Пакет OpenVPN 2.7.10, неизменённый официальный MSI: https://swupdate.openvpn.org/community/releases/OpenVPN-2.7.10-I001-amd64.msi\r\n'
    'Исходники OpenVPN: https://github.com/OpenVPN/openvpn ; драйвер: https://github.com/OpenVPN/tap-windows6 . Лицензии входят в официальный установщик.\r\n').encode('utf-8-sig')
provenance=json.loads(old['DELIVERY-PROVENANCE.json'])
provenance['previous_runtime_sha256']=sha(raw)
provenance['previous_runtime_commit']='c65b638692d2712d085c406d28187669a4594aa8'
provenance['build_commit']=os.environ['GITHUB_SHA']
provenance['changed_managed_assemblies']=['PomogatorVpn.dll']
provenance['driver_msi']={'sha256':sha(msi),'source':'https://swupdate.openvpn.org/community/releases/OpenVPN-2.7.10-I001-amd64.msi'}
actual['DELIVERY-PROVENANCE.json']=(json.dumps(provenance,indent=2,ensure_ascii=False)+'\n').encode()
actual['SHA256SUMS.txt']=''.join(f'{sha(v)}  {n}\n' for n,v in sorted(actual.items()) if n!='SHA256SUMS.txt').encode()
changed={n for n in old if old[n]!=actual[n]}
assert changed<= {'PomogatorVpn.dll','PomogatorVpn.deps.json','START-RU.txt','DELIVERY-PROVENANCE.json','SHA256SUMS.txt'}
assert set(actual)-set(old)=={'drivers/OpenVPN-2.7.10-I001-amd64.msi'}
assert all(old[n]==actual[n] for n in ('xray.exe','xray-tun.exe','wintun.dll','Core.dll','PomogatorVpn.exe','WindowsProbe.exe'))
stage=pathlib.Path('runtime-stage'); stage.mkdir(exist_ok=True)
report=pathlib.Path('delivery-report');report.mkdir(exist_ok=True)
archive=stage/'PomogatorVpn-0.4.11-win-x64.zip'
with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=False) as z:
    for n,v in sorted(actual.items()):z.writestr(n,v)
with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None and len(z.namelist())==len(actual)
    assert all(z.read(n)==v for n,v in actual.items())
    z.extractall('runtime-expanded')
info={'sha256':sha(archive.read_bytes()),'bytes':archive.stat().st_size,'files':len(actual),'changes':sorted(changed),'unchanged_xray_tun_sha256':sha(actual['xray-tun.exe']),'msi_sha256':sha(msi)}
(report/'runtime-package.json').write_text(json.dumps(info,indent=2),encoding='utf-8')
(stage/'SHA256.txt').write_text(info['sha256']+'  '+archive.name+'\n')
print('RUNTIME_0411',json.dumps(info))
