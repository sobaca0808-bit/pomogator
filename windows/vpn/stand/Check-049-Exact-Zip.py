import pathlib,urllib.request,urllib.error,hashlib,zipfile,os,json
artifact="17388732763"
sha="7a53ea5ea24f2ba2ad0ac04bc9cb491c1a67bbd8292df170b8316947416f98b4"
size=100236426
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**kw): return None
req=urllib.request.Request("https://api.github.com/repos/sobaca0808-bit/pomogator/actions/artifacts/"+artifact+"/zip",headers={"Authorization":"Bearer "+os.environ["GH_TOKEN"],"Accept":"application/vnd.github+json","User-Agent":"pmt-049-delivery-check"})
try:
    urllib.request.build_opener(NoRedirect).open(req,timeout=30)
    raise RuntimeError("No signed artifact redirect")
except urllib.error.HTTPError as e:
    if e.code not in (301,302,303,307,308): raise RuntimeError("GitHub API status "+str(e.code))
    signed=e.headers["Location"]
assert signed.startswith("https://")
d=pathlib.Path("runtime-stage");d.mkdir()
path=d/"PomogatorVpn-0.4.9-win-x64.zip"
with urllib.request.urlopen(signed,timeout=90) as r,path.open("wb") as w:
    while b:=r.read(1<<20): w.write(b)
raw=path.read_bytes()
assert len(raw)==size and hashlib.sha256(raw).hexdigest()==sha
with zipfile.ZipFile(path) as z:
    assert z.testzip() is None
    names=z.namelist()
    assert len(set(n.casefold() for n in names))==len(names)
    for n in names:
        pp=pathlib.PurePosixPath(n)
        assert not pp.is_absolute() and ".." not in pp.parts and "\\" not in n and ":" not in n
    z.extractall("runtime-expanded")
    info={"sha256":sha,"bytes":size,"files":len(names),"pe":sum(z.read(n).startswith(b"MZ") for n in names)}
out=pathlib.Path("delivery-report");out.mkdir(exist_ok=True)
(out/"runtime-package.json").write_text(json.dumps(info),encoding="utf-8")
print("EXACT_PUBLISHED_ARTIFACT",artifact,info)
