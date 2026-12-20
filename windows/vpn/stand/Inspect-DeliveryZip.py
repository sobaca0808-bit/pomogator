import hashlib, pathlib, sys, zipfile, stat, collections
src=pathlib.Path(sys.argv[1])
dest=pathlib.Path(sys.argv[2]).resolve()
expected='9528bd2d0a456b00834f6ccfae95557ff669aa12636ed0c7f6763366b76e838c'
assert hashlib.sha256(src.read_bytes()).hexdigest()==expected
with zipfile.ZipFile(src) as z:
    seen=set(); total=0; files=0; methods=collections.Counter()
    for i in z.infolist():
        target=(dest/i.filename).resolve()
        name=i.filename.lower()
        assert target.is_relative_to(dest) and target!=dest and '\\' not in i.filename and ':' not in i.filename and target.as_posix().casefold() not in seen and not stat.S_ISLNK(i.external_attr>>16), 'unsafe path'
        seen.add(target.as_posix().casefold())
        assert not i.flag_bits & 1 and i.compress_type in (0,8), 'encryption/nonstandard compression'
        total+=i.file_size
        assert total<=1000000000 and len(seen)<=10000
        if not i.is_dir():
            files+=1; methods[i.compress_type]+=1
            # Original has the documented Xray corresponding-source ZIP; verify but do not modify it.
            assert name == 'xray-tun-source.zip' or not name.endswith(('.zip','.rar','.7z','.tar','.gz','.cab','.xz')), 'nested archive'
            with z.open(i) as f: assert name == 'xray-tun-source.zip' or f.read(4) not in (b'PK\x03\x04',b'PK\x05\x06',b'PK\x07\x08'), 'nested zip magic'
    assert files==511 and z.testzip() is None
    print('ORIGINAL_ZIP_STRUCTURE PASS (contains documented source ZIP)',src.stat().st_size,'bytes',files,'files',dict(methods),'uncompressed',total)
    z.extractall(dest)
