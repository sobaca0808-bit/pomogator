"""Field candidate packaging; original 0.4.12 managed binaries untouched."""
import hashlib, json, os, pathlib, zipfile
sha=lambda b:hashlib.sha256(b).hexdigest()
raw=pathlib.Path('base-0412.zip').read_bytes()
assert sha(raw)=='afde7aaa269fb010f42cc2a62ee04de4c2df519d1ad379747fd4b4e1cfa46a63'
with zipfile.ZipFile('base-0412.zip') as z:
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
engine=pathlib.Path('engine-output/xray-tun.exe').read_bytes()
assert sha(engine)=='da1fb43d4bf25ea4c768aa930df370fd4b8c0b8722c01eb696cc9d4c172bf310'
assert engine.startswith(b'MZ') and engine!=old['xray-tun.exe']
source=pathlib.Path('engine-output/XRAY-TUN-SOURCE-WFP004.zip').read_bytes()
url=os.environ['SOURCE_ARTIFACT_URL']
assert url.startswith('https://github.com/sobaca0808-bit/pomogator/actions/runs/')
actual=dict(old)
actual['xray-tun.exe']=engine
actual['START-RU.txt']=old['START-RU.txt']+('\r\nЭкспериментальная сборка WFP004 на базе 0.4.12 (версия интерфейса остаётся 0.4.12). '
    'Испытывать только после отдельного согласования. Не отключать защиту. Полностью распаковать в новую папку; сохранить прежний рабочий клиент и настройки. '
    'Сначала убедиться в нормальном HTTPS через выбранный профиль в локальном режиме. Затем проверить TAP, сохранить журнал, штатно отключить и проверить обычный HTTPS. '
    'При предупреждении безопасности или ошибке остановиться. Не импортировать и не публиковать секреты.\r\n').encode('utf-8')
notice=old['XRAY-TUN-NOTICE.txt'].decode('utf-8-sig')
actual['XRAY-TUN-NOTICE.txt']=(notice+'\r\nWFP004 candidate: additional IPv4 TCP inbound ALE reauthorization rule. Exact corresponding modified source: '+url+'; SHA-256 '+sha(source)+'. Patch: https://github.com/sobaca0808-bit/pomogator/blob/4f2a5faf676a07b0db8a776cb7eb636e545fe43f/windows/vpn/stand/Apply-Wfp004.py\r\n').encode('utf-8')
p=json.loads(old['DELIVERY-PROVENANCE.json'])
p.update(previous_runtime_sha256=sha(raw),previous_runtime_commit=p['build_commit'],build_commit=os.environ['GITHUB_SHA'],
         changed_managed_assemblies=[],source_archive=url,source_sha256=sha(source),
         new_tun_engine_sha256=sha(engine),source_patch_reference='4f2a5faf676a07b0db8a776cb7eb636e545fe43f',
         candidate='0.4.12-WFP004',tested_engine_sha256=sha(engine))
actual['DELIVERY-PROVENANCE.json']=(json.dumps(p,indent=2,ensure_ascii=False)+'\n').encode()
actual['SHA256SUMS.txt']=''.join(f'{sha(v)}  {n}\n' for n,v in sorted(actual.items()) if n!='SHA256SUMS.txt').encode()
changed={n for n in old if old[n]!=actual[n]}
assert changed=={'xray-tun.exe','START-RU.txt','XRAY-TUN-NOTICE.txt','DELIVERY-PROVENANCE.json','SHA256SUMS.txt'}
assert set(old)==set(actual)
assert all(old[n]==actual[n] for n in ('PomogatorVpn.exe','PomogatorVpn.dll','Core.dll','xray.exe','wintun.dll','drivers/OpenVPN-2.7.10-I001-amd64.msi'))
stage=pathlib.Path('runtime-stage');stage.mkdir(exist_ok=True)
report=pathlib.Path('delivery-report');report.mkdir(exist_ok=True)
archive=stage/'PomogatorVpn-0.4.12-WFP004-candidate-win-x64.zip'
with zipfile.ZipFile(archive,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=False) as z:
    for n,v in sorted(actual.items()):z.writestr(n,v)
with zipfile.ZipFile(archive) as z:
    assert z.testzip() is None and len(z.namelist())==len(actual)
    assert all(z.read(n)==v for n,v in actual.items())
    z.extractall('runtime-expanded')
info={'sha256':sha(archive.read_bytes()),'bytes':archive.stat().st_size,'files':len(actual),'changes':sorted(changed),'xray_tun_sha256':sha(engine),'source_sha256':sha(source),'filename':archive.name}
(report/'runtime-package.json').write_text(json.dumps(info,indent=2),encoding='utf-8')
(stage/'SHA256.txt').write_text(info['sha256']+'  '+archive.name+'\n')
print('RUNTIME_WFP004',json.dumps(info))
