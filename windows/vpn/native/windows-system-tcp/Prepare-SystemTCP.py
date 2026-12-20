"""Prepare the exact previously tested Xray 26.11.9 source for Windows native TCP NAT."""
import hashlib, pathlib, shutil, zipfile
base=pathlib.Path("base-kit/XRAY-TUN-SOURCE.zip")
assert hashlib.sha256(base.read_bytes()).hexdigest()=="18431e5d76fbbea9a1b37f22e487001d9b26692335d289f891535f2fe6c29942"
with zipfile.ZipFile(base) as z:
    assert z.testzip() is None
    for p in z.namelist():
        n=pathlib.PurePosixPath(p)
        assert not n.is_absolute() and ".." not in n.parts and n.parts[0]=="xray-tun"
    z.extractall("native-build")
src=pathlib.Path("native-build/xray-tun/proxy/tun")
def replace(p,old,new):
    f=src/p
    s=f.read_text(encoding="utf-8")
    assert s.count(old)==1, (p,old)
    f.write_text(s.replace(old,new), encoding="utf-8", newline="\n")
replace("handler.go","NewStack(t.ctx, tunStackOptions, t)","newInboundStack(t.ctx, tunStackOptions, t, tunName)")
replace("stack.go","type stack struct {","type stack struct {\n\t// Alternative TCP implementation is installed only by the owned Windows inbound.\n\ttcpAlternate interface { input([]byte); close() }")
replace("stack.go","s.mu.Unlock()\n\tfor _, c := range conns {","s.mu.Unlock()\n\tif s.tcpAlternate != nil { s.tcpAlternate.close() }\n\tfor _, c := range conns {")
replace("stack.go","\tif s.verify && b[0]>>4 == 4","\tif s.tcpAlternate != nil && p.proto == protoTCP {\n\t\tif rest == 0 { s.tcpAlternate.input(b) }\n\t\treturn\n\t}\n\tif s.verify && b[0]>>4 == 4")
replace("handler.go","\terr = tunStack.Start()\n\tif err != nil {\n\t\t_ = tunStack.Close()\n\t\t_ = tunInterface.Close()\n\t\treturn err\n\t}\n\n\terr = tunInterface.Start()\n\tif err != nil {\n\t\t_ = tunStack.Close()\n\t\t_ = tunInterface.Close()\n\t\treturn err\n\t}","\tstart := []func() error{tunStack.Start, tunInterface.Start}\n\t// Native Windows TCP requires its own interface address to exist before binding.\n\tif _, ok := tunStack.(interface{ startAfterTun() }); ok {\n\t\tstart[0], start[1] = start[1], start[0]\n\t}\n\tfor _, fn := range start {\n\t\tif err = fn(); err != nil {\n\t\t\t_ = tunStack.Close()\n\t\t\t_ = tunInterface.Close()\n\t\t\treturn err\n\t\t}\n\t}")
for p in pathlib.Path(__file__).parent.glob("stack_pmt_*.go"):
    shutil.copyfile(p,src/p.name)
print("Pinned Xray source verified; only inbound TCP translation/start ordering changed")
