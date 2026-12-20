import hashlib, json, os, pathlib, re, sys, zipfile
base=pathlib.Path('working-base/PomogatorVpn-0.4.8-example-control-win-x64.zip')
root=pathlib.Path('base-kit')
report=pathlib.Path('delivery-report'); report.mkdir(exist_ok=True)
stage=pathlib.Path('runtime-stage'); stage.mkdir(exist_ok=True)
sha=lambda b:hashlib.sha256(b).hexdigest()
raw=base.read_bytes()
assert sha(raw)=='cf7999dadc05e4032640e1f0b494316c93969b11750aff0662911c75d17eeb8c','Wrong working baseline'
with zipfile.ZipFile(base) as z:
    assert z.testzip() is None
    names=[i.filename for i in z.infolist() if not i.is_dir()]
    for n in names:
        p=pathlib.PurePosixPath(n)
        assert not p.is_absolute() and '..' not in p.parts and '\\' not in n and ':' not in n
    assert len(set(n.casefold() for n in names))==len(names)
    old={n:z.read(n) for n in names}
    pins={
       'PomogatorVpn.exe':'8f9cc13cdba2c128c28389db7b3f5e26a30cefba33b37b824f0e41ab4457d4a1',
       'xray-tun.exe':'7f291e3b48dd055dfc9ed6e5497d4cf617d529bcb6fc54bf329f648281d87ed3',
       'xray.exe':'1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185',
       'wintun.dll':'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce',
       'Core.dll':'36bec2338fb526bacd82accc9089efb8b88e8d70216b1497826e0734cfddb252',
       'WindowsProbe.exe':'ad092ffbc869a65d8d37609778d9ad3843e4d1abf02bb1e74f0b5e825ffb2850'}
    for n,d in pins.items():
        assert sha(old[n])==d, 'Baseline dependency mismatch: '+n
    manifest=old['SHA256SUMS.txt'].decode('utf-8-sig').splitlines()
    checked=set()
    for line in manifest:
        m=re.fullmatch(r'([0-9a-fA-F]{64})  (.+)',line)
        assert m,line
        n=m[2].replace('\\','/')
        assert n in old and sha(old[n])==m[1].lower(),n
        checked.add(n)
    assert checked==set(old)-{'SHA256SUMS.txt'},'Baseline manifest coverage incomplete'
    print('WORKING_BASELINE_VERIFIED',sha(raw),len(names),'files',len(checked),'manifest hashes')
    if '--extract-base' in sys.argv:
        assert not root.exists()
        z.extractall(root)
        sys.exit()
source=pathlib.Path('engine-download/XRAY-TUN-SOURCE.zip').read_bytes()
source_sha=sha(source)
assert sha(old['XRAY-TUN-SOURCE.zip'])=='18431e5d76fbbea9a1b37f22e487001d9b26692335d289f891535f2fe6c29942'
(stage/'XRAY-TUN-SOURCE.zip').write_bytes(source)
if '--source-only' in sys.argv:
    print('EXACT_CORRESPONDING_SOURCE',source_sha);sys.exit()
deps=set()
d=json.loads(old['PomogatorVpn.deps.json'])
for v in d['targets'][d['runtimeTarget']['name']].values():
    for k in ('runtime','native','resources','runtimeTargets'):
        deps.update(v.get(k,{}))
assert deps<=old.keys() and len(deps)==240
satellites={n for n in old if re.fullmatch(r'[^/]+/[^/]+\.resources\.dll',n)}
assert len(satellites)==221
extra={'PomogatorVpn.exe','WindowsProbe.exe','PomogatorVpn.deps.json','PomogatorVpn.runtimeconfig.json','xray.exe','xray-tun.exe','wintun.dll','geoip.dat','geosite.dat','WINTUN-LICENSE.txt','XRAY-LICENSE.txt','XRAY-TUN-NOTICE.txt'}
keep=deps|satellites|extra
assert keep<=old.keys()
actual={n:old[n] for n in keep}
for n in ('PomogatorVpn.dll','Core.dll'):
    v=(pathlib.Path('candidate-build')/n).read_bytes()
    assert v.startswith(b'MZ')
    for marker in ('PMT_AB_FIXTURE','PMT_AB_ROLLBACK_MODE','PMT_AB_ROLLBACK_GATE','TunAbFixture','RollbackGate'):
        assert marker.encode() not in v and marker.encode('utf-16le') not in v, 'Fixture in production '+n
    actual[n]=v
    print('FRESH_BUILD',n,sha(v))
actual['GVISOR-LICENSE.txt']=pathlib.Path('engine-download/GVISOR-LICENSE.txt').read_bytes()
if pathlib.Path('engine-download/GVISOR-NOTICE.txt').exists():
    actual['GVISOR-NOTICE.txt']=pathlib.Path('engine-download/GVISOR-NOTICE.txt').read_bytes()
actual['xray-tun.exe']=pathlib.Path('engine-download/xray-tun.exe').read_bytes()
assert actual['xray-tun.exe'].startswith(b'MZ') and actual['xray-tun.exe']!=old['xray-tun.exe']
actual['PomogatorVpn.deps.json']=actual['PomogatorVpn.deps.json'].replace(b'PomogatorVpn/0.4.8',b'PomogatorVpn/0.4.10')
source_url=os.environ['SOURCE_ARTIFACT_URL']
assert source_url.startswith('https://github.com/sobaca0808-bit/pomogator/actions/runs/')
notice=actual['XRAY-TUN-NOTICE.txt']
assert b'Corresponding source: XRAY-TUN-SOURCE.zip.' in notice
actual['XRAY-TUN-NOTICE.txt']=notice.replace(b'Corresponding source: XRAY-TUN-SOURCE.zip.',('Corresponding source: '+source_url+'; SHA-256 '+source_sha+'. Recipe and patches: https://github.com/sobaca0808-bit/pomogator/tree/'+os.environ['GITHUB_SHA']+'/windows/vpn/native/tap-0410.').encode())
actual['START-RU.txt']=('ПОМОГАТОР VPN 0.4.10 — TAP-Windows6 / Wintun, Windows x64\r\n'
    'Распакуйте ZIP полностью в отдельную папку, откройте PomogatorVpn.exe.\r\n'
    'Для испытания используйте только согласованный профиль, предварительно проверенный через штатный HTTPS.\r\n'
    'При сообщении об опасном файле не продолжайте запуск. Защиту не отключайте.\r\n'
    'Маршрутизация B и штатное восстановление сохранены. TAP по умолчанию, Wintun — резерв в Настройках. Для TAP требуется штатно установленный подписанный драйвер OpenVPN 2.7.10 (TAP-Windows6 9.27.0), его официальная ссылка: https://swupdate.openvpn.org/community/releases/OpenVPN-2.7.10-I001-amd64.msi . Установка — отдельное согласованное действие. Полевой результат ещё не подтверждён.\r\n').encode('utf-8-sig')
actual['B-ROLLBACK-README-RU.txt']=pathlib.Path('windows/vpn/stand/B-ROLLBACK-README-RU.txt').read_bytes()
actual['XRAY-TUN-NOTICE.txt']=(actual['XRAY-TUN-NOTICE.txt'].decode('utf-8').replace('Patched Git tree: 06c5acaf9cb47e5c7f668478f3672ef71c969dff','Baseline patched Git tree: 06c5acaf9cb47e5c7f668478f3672ef71c969dff')+'\r\nAdditional change: TAP-Windows6 transport and gVisor TCP with Wintun fallback on Pomogator Windows inbound; source archive includes exact changes.\r\n').encode('utf-8')
provenance={'baseline_commit':'4d617c3481abac37e391ff6c45584729032e95f8','baseline_run':50544692818,'baseline_zip_sha256':sha(raw),'source_patch_reference':'1f11513743ea5a3dc3054ac33029c0ac6b880f20','build_commit':os.environ['GITHUB_SHA'],'source_archive':source_url,'source_sha256':source_sha,'new_managed_assemblies':['PomogatorVpn.dll','Core.dll'],'new_tun_engine_sha256':sha(actual['xray-tun.exe']),'unchanged_runtime_pe':{n:sha(v) for n,v in actual.items() if v.startswith(b'MZ') and n not in ('PomogatorVpn.dll','Core.dll','xray-tun.exe')}}
actual['DELIVERY-PROVENANCE.json']=(json.dumps(provenance,indent=2,ensure_ascii=False)+'\n').encode()
actual['SHA256SUMS.txt']=''.join(f'{sha(v)}  {n}\n' for n,v in sorted(actual.items())).encode()
for n,v in actual.items():
    assert not n.lower().endswith(('.zip','.rar','.7z','.tar','.gz','.cab','.xz'))
    if v.startswith(b'MZ') and n not in ('PomogatorVpn.dll','Core.dll','xray-tun.exe'):assert old[n]==v
archive=stage/'PomogatorVpn-0.4.10-win-x64.zip'
with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=False) as z:
    for n,v in sorted(actual.items()):z.writestr(n,v)
with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None and len(z.namelist())==len(actual)
    assert all(z.read(n)==v for n,v in actual.items())
    z.extractall('runtime-expanded')
info={'sha256':sha(archive.read_bytes()),'bytes':archive.stat().st_size,'files':len(actual),'pe':sum(v.startswith(b'MZ') for v in actual.values()),'source_sha256':source_sha,'baseline_sha256':sha(raw)}
(report/'runtime-package.json').write_text(json.dumps(info,indent=2),encoding='utf-8')
(stage/'SHA256.txt').write_text(info['sha256']+'  '+archive.name+'\n')
print('FRESH_RUNTIME_PACKAGE',json.dumps(info))
