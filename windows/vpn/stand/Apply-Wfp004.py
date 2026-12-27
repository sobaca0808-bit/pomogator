from pathlib import Path
import hashlib, zipfile, sys

archive = Path(sys.argv[1])
expected = "e8c82d17ed142fb8523d801a452da4e5228c10fbd7e4e5c6fe92fa3078c37e9f"
if hashlib.sha256(archive.read_bytes()).hexdigest() != expected:
    raise SystemExit("Pinned source digest mismatch")
dest = Path("native-build").resolve()
with zipfile.ZipFile(archive) as z:
    for m in z.infolist():
        target = (dest / m.filename).resolve()
        if not target.is_relative_to(dest):
            raise SystemExit("Unsafe source archive path")
    z.extractall(dest)
p = dest / "xray-tun/proxy/tun/tun_windows_wfp.go"
s = p.read_text(encoding="utf-8")
anchor = '\t\tfor _, l := range block {'
if s.count(anchor) != 1 or 'throughTUN := permit{"through the TUN", []fwpmFilterCondition0{onTUN(&fwpmConditionIPLocalInterface), onTUN(layer.via)}}' not in s or 'non-peer default deny' not in s:
    raise SystemExit("Unexpected baseline source; no patch")
addition = '''		// Inbound TCP reauthorization on an outbound ALE flow has no next-hop interface.
		// Require both the original local interface and actual arrival interface to be this TUN.
		// Soft permit only: every other sublayer retains its block/veto rights.
		if layer.key == &fwpmLayerALEAuthConnectV4 {
			if err := add(layer.key, "permit inbound TCP reauthorization through the TUN", 0, fwpActionPermit, weightPermit, pmtInboundReauthConditions(onTUN)...); err != nil {
				return err
			}
		}
'''
s = s.replace(anchor, addition + anchor)
s += '''
// pmtInboundReauthConditions is deliberately restricted to IPv4 TCP reauthorization.
func pmtInboundReauthConditions(onTUN func(*windows.GUID) fwpmFilterCondition0) []fwpmFilterCondition0 {
	return []fwpmFilterCondition0{
		{fieldKey: fwpmConditionFlags, matchType: fwpMatchFlagsAllSet, conditionValue: fwpValue0{typ: fwpUint32, value: 4}}, // FWP_CONDITION_FLAG_IS_REAUTHORIZE
		condition(&fwpmConditionIPProtocol, fwpUint8, windows.IPPROTO_TCP),
		onTUN(&fwpmConditionIPLocalInterface),
		onTUN(&fwpmConditionIPArrivalInterface),
	}
}
'''
p.write_text(s, encoding="utf-8")
p.with_name("wfp004_candidate_windows_test.go").write_text('''package tun
import ("testing"; "golang.org/x/sys/windows")
func TestPmtInboundReauthScope(t *testing.T) {
	const dummy = uintptr(123)
	got := pmtInboundReauthConditions(func(g *windows.GUID) fwpmFilterCondition0 { return condition(g, fwpUint64, dummy) })
	want := []fwpmFilterCondition0{
		{fieldKey:fwpmConditionFlags, matchType:fwpMatchFlagsAllSet,conditionValue:fwpValue0{typ:fwpUint32,value:4}},
		condition(&fwpmConditionIPProtocol,fwpUint8,6),
		condition(&fwpmConditionIPLocalInterface,fwpUint64,dummy),
		condition(&fwpmConditionIPArrivalInterface,fwpUint64,dummy),
	}
	if len(got)!=len(want) { t.Fatal("wrong number of conditions") }
	for i := range want { if got[i]!=want[i] { t.Fatalf("condition %d mismatch",i) } }
}
''', encoding="utf-8")
print("WFP004 candidate: exact source digest verified, one IPv4 TCP reauthorization rule added")
