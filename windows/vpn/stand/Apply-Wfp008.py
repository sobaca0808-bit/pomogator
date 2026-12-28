"""Apply only the external peer inbound reauthorization amendment atop the pinned WFP004 source.
Run Apply-Wfp004.py first. Fail closed on unexpected source shape; never widen the old rules.
"""
from pathlib import Path
import sys, re
p=Path("native-build/xray-tun/proxy/tun/pomogator_windows.go")
w=p.with_name("tun_windows_wfp.go")
s=p.read_text(encoding="utf-8")
t=w.read_text(encoding="utf-8")
anchor=r'(?m)^([ \t]*)if\s+err\s*:=\s*addPomogatorPeerPermits\(\s*&pinner\s*,\s*ids\s*\[\s*len\(ids\)\s*-\s*1\s*\]\s*,\s*peer\s*,\s*add\s*\)\s*;\s*err\s*!=\s*nil\s*\{\s*return\s+err\s*\}'
matches=list(re.finditer(anchor,t))
checks={
    "one canonical image call":len(matches)==1,
    "non-peer partition":'non-peer default deny' in t,
    "previous inbound TUN fix":'pmtInboundReauthConditions(onTUN)' in t,
    "one peer permits function":s.count('func addPomogatorPeerPermits(')==1,
    "original app scope present":'fwpmConditionALEOriginalAppID' in s,
    "next hop scope present":'fwpmConditionIPNexthopInterface' in s,
    "amendment absent":'func addPomogatorPeerInboundReauth(' not in s,
}
if not all(checks.values()):
    raise SystemExit("Unexpected WFP004 source; failed: "+", ".join(k for k,v in checks.items() if not v))
# Preserve the original canonical image selection; never add a legacy image grant.
end=matches[0].end()
t=t[:end]+'''
	if err := addPomogatorPeerInboundReauth(&pinner, ids[len(ids)-1], peer, add); err != nil {
		return err
	}'''+t[end:]
s+='''
// When an inbound packet reauthorizes an outbound ALE_AUTH_CONNECT flow,
// NEXTHOP_INTERFACE may not be present. Require the verified physical
// uplink as both local and actual arrival interface instead. No initial
// authorization, no UDP/IPv6, no PPP change, no broad redirector exception.
// Only the exact native executable AppID can receive this additional soft permit.
func addPomogatorPeerInboundReauth(pinner *runtime.Pinner, appID *fwpByteBlob, peer pomogatorPeer, add pomogatorAddFilter) error {
	if peer.protocol != windows.IPPROTO_TCP || uint64(peer.uplink)>>48 == 23 {
		return nil
	}
	uplink := new(uint64)
	*uplink = uint64(peer.uplink)
	pinner.Pin(uplink)
	source := peer.source.As4()
	server := peer.server.Addr().As4()
	return add(&fwpmLayerALEAuthConnectV4, "permit verified peer inbound TCP reauthorization", 0, fwpActionPermit, weightXray,
		{fieldKey: fwpmConditionFlags, matchType: fwpMatchFlagsAllSet, conditionValue: fwpValue0{typ: fwpUint32, value: 4}},
		condition(&fwpmConditionALEAppID, fwpByteBlobType, uintptr(unsafe.Pointer(appID))),
		condition(&fwpmConditionIPProtocol, fwpUint8, windows.IPPROTO_TCP),
		condition(&fwpmConditionIPRemoteAddress, fwpUint32, uintptr(binary.BigEndian.Uint32(server[:]))),
		condition(&fwpmConditionIPRemotePort, fwpUint16, uintptr(peer.server.Port())),
		condition(&fwpmConditionIPLocalAddress, fwpUint32, uintptr(binary.BigEndian.Uint32(source[:]))),
		condition(&fwpmConditionIPLocalInterface, fwpUint64, uintptr(unsafe.Pointer(uplink))),
		condition(&fwpmConditionIPArrivalInterface, fwpUint64, uintptr(unsafe.Pointer(uplink))))
}
'''
# A struct literal passed as a variadic argument needs its explicit type.
s=s.replace('\n\t\t{fieldKey: fwpmConditionFlags,', '\n\t\tfwpmFilterCondition0{fieldKey: fwpmConditionFlags,')
w.write_text(t,encoding="utf-8")
p.write_text(s,encoding="utf-8")
p.with_name("wfp008_candidate_windows_test.go").write_text('''package tun
import (
	"net/netip"
	"runtime"
	"testing"
	"unsafe"
	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

func TestPmtPeerInboundReauthScope(t *testing.T) {
	for _, c := range []struct{name string; protocol uint8; luid winipcfg.LUID; want int}{
		{"tcp-ethernet",windows.IPPROTO_TCP,winipcfg.LUID(6)<<48|123,1},
		{"udp-ethernet",windows.IPPROTO_UDP,winipcfg.LUID(6)<<48|123,0},
		{"tcp-ppp",windows.IPPROTO_TCP,winipcfg.LUID(23)<<48|123,0},
		{"udp-ppp",windows.IPPROTO_UDP,winipcfg.LUID(23)<<48|123,0},
	} {
		t.Run(c.name,func(t *testing.T) {
			peer:=pomogatorPeer{netip.MustParseAddrPort("192.0.2.10:8443"),netip.MustParseAddr("192.0.2.33"),c.luid,c.protocol}
			blob:=new(fwpByteBlob)
			var pin runtime.Pinner
			pin.Pin(blob)
			defer pin.Unpin()
			calls:=0
			err:=addPomogatorPeerInboundReauth(&pin,blob,peer,func(layer *windows.GUID,name string,flags,action uint32,weight uint8,conditions ...fwpmFilterCondition0) error {
				calls++
				if c.want!=1 || *layer!=fwpmLayerALEAuthConnectV4 || name!="permit verified peer inbound TCP reauthorization" ||
					flags!=0 || action!=fwpActionPermit || weight!=weightXray || len(conditions)!=8 ||
					weightXray<=weightBlock || weightXray<=weightAllExceptLAN {t.Fatal("unexpected permit, layer, weight or scope")}
				p:=conditions[6].conditionValue.value
				if p==0 {t.Fatal("missing LUID")}
				want:=[]fwpmFilterCondition0{
					{fieldKey:fwpmConditionFlags,matchType:fwpMatchFlagsAllSet,conditionValue:fwpValue0{typ:fwpUint32,value:4}},
					condition(&fwpmConditionALEAppID,fwpByteBlobType,uintptr(unsafe.Pointer(blob))),
					condition(&fwpmConditionIPProtocol,fwpUint8,6),
					condition(&fwpmConditionIPRemoteAddress,fwpUint32,0xc000020a),
					condition(&fwpmConditionIPRemotePort,fwpUint16,8443),
					condition(&fwpmConditionIPLocalAddress,fwpUint32,0xc0000221),
					condition(&fwpmConditionIPLocalInterface,fwpUint64,p),
					condition(&fwpmConditionIPArrivalInterface,fwpUint64,p),
				}
				for i:=range want {if conditions[i]!=want[i] {t.Fatalf("condition %d mismatch",i)}}
				return nil
			})
			if err!=nil || calls!=c.want {t.Fatalf("calls=%d err=%v want=%d",calls,err,c.want)}
		})
	}
}
''',encoding="utf-8")
print("WFP008 exact add-only amendment: one soft IPv4 TCP verified peer inbound reauth permit")
