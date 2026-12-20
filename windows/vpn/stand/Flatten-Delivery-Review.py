import hashlib, io, json, pathlib, stat, zipfile
root=pathlib.Path.cwd()/'flat-stage'
root.mkdir(exist_ok=True)
output=root/'STAGING-ONLY-PomogatorVpn-0.4.8-B-win-x64.zip'
sha=lambda b:hashlib.sha256(b).hexdigest()
inner=(pathlib.Path.cwd()/'candidate'/'PomogatorVpn-0.4.8-B-rollback-win-x64.zip').read_bytes()
assert sha(inner)=='9528bd2d0a456b00834f6ccfae95557ff669aa12636ed0c7f6763366b76e838c'
with zipfile.ZipFile(io.BytesIO(inner)) as old:
    assert old.testzip() is None
    oldfiles={i.filename:old.read(i) for i in old.infolist() if not i.is_dir()}
assert len(oldfiles)==511
sourcezip=oldfiles['XRAY-TUN-SOURCE.zip']
with zipfile.ZipFile(io.BytesIO(sourcezip)) as src:
    assert src.testzip() is None
    sources={}
    for i in src.infolist():
        if i.is_dir():continue
        pp=pathlib.PurePosixPath(i.filename)
        assert not pp.is_absolute() and '..' not in pp.parts and '\\' not in i.filename and ':' not in i.filename and not stat.S_ISLNK(i.external_attr>>16) and not (i.flag_bits & 1)
        sources['XRAY-TUN-SOURCE/'+i.filename]=src.read(i)
assert len(sources)==1199
new={k:v for k,v in oldfiles.items() if k not in ('XRAY-TUN-SOURCE.zip','SHA256SUMS.txt')}
notice=new['XRAY-TUN-NOTICE.txt']
assert notice.count(b'Corresponding source: XRAY-TUN-SOURCE.zip.')==1
new['XRAY-TUN-NOTICE.txt']=notice.replace(b'Corresponding source: XRAY-TUN-SOURCE.zip.',b'Corresponding source: XRAY-TUN-SOURCE/xray-tun/ (original corresponding source, extracted without modification).')
assert not (set(new)&set(sources))
new.update(sources)
pack={'status':'staging only, not approved for distribution','original_actions_artifact':17365633863,'original_inner_sha256':sha(inner),'original_source_zip_sha256':sha(sourcezip),'source_files_preserved':len(sources),'packaging_changes':['unpack corresponding source ZIP as directory','update corresponding-source notice','regenerate current manifest','add this packaging provenance record'],'executable_payload':'unchanged'}
new['DELIVERY-PROVENANCE.json']=(json.dumps(pack,indent=2)+'\n').encode()
new['SHA256SUMS.txt']=''.join(f'{sha(v)}  {k}\n' for k,v in sorted(new.items())).encode()
assert len(new)==1710 and len({k.casefold() for k in new})==len(new)
for k,v in new.items():
    assert not k.lower().endswith(('.zip','.rar','.7z','.tgz','.tar','.gz','.cab','.xz')) and v[:4] not in (b'PK\x03\x04',b'PK\x05\x06',b'PK\x07\x08')
with zipfile.ZipFile(output,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6,allowZip64=False) as z:
    for k,data in sorted(new.items()):
        info=zipfile.ZipInfo(k,(2026,12,20,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED;info.create_system=0
        z.writestr(info,data)
with zipfile.ZipFile(output) as z:
    assert z.testzip() is None
    assert len(z.infolist())==1710 and all(i.compress_type==zipfile.ZIP_DEFLATED and not i.flag_bits&1 for i in z.infolist())
    for k,v in oldfiles.items():
        if k not in ('XRAY-TUN-SOURCE.zip','SHA256SUMS.txt','XRAY-TUN-NOTICE.txt'):assert z.read(k)==v,k
    for k,v in sources.items():assert z.read(k)==v,k
    assert all(sha(z.read(k))==v for v,k in (l.split('  ',1) for l in z.read('SHA256SUMS.txt').decode().splitlines()))
    pe=[k for k,v in oldfiles.items() if v.startswith(b'MZ')]
    assert len(pe)==468 and all(z.read(k)==oldfiles[k] for k in pe)
print('STAGING ONLY:',output.name,'SIZE',output.stat().st_size,'SHA256',sha(output.read_bytes()),'FILE_COUNT',len(new),'PE_IDENTICAL',len(pe),'SOURCE_FILES_IDENTICAL',len(sources),'CRC OK; standard Deflate, no encryption, no nested ZIP')
