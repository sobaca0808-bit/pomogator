//go:build windows

package tun

import (
    "bytes"
    "encoding/binary"
    "net/netip"
    "testing"
    "time"
)
func pmtPacket(src,dst netip.AddrPort,seq uint32,flags byte,payload []byte)[]byte{
    b:=make([]byte,40+len(payload))
    putIPHeader(b,protoTCP,src.Addr(),dst.Addr())
    b[32]=0x50;b[33]=flags
    binary.BigEndian.PutUint32(b[24:28],seq)
    copy(b[40:],payload)
    setIPLength(b[:20],len(b))
    pmtRewrite(b,src,dst)
    return b
}
func TestPmtWindowsSystemNat(t *testing.T){
    a:=netip.MustParseAddr("198.18.240.1");v:=a.Next()
    src:=netip.AddrPortFrom(a,54321)
    dst:=netip.MustParseAddrPort("198.51.100.10:443")
    l:=newLink()
    var sent [][]byte
    l.out=func(b []byte){sent=append(sent,bytes.Clone(b))}
    n:=newPmtNat(l,a,v,nil)
    n.port=41000
    defer n.close()
    syn:=pmtPacket(src,dst,1234,tcpSyn,nil)
    n.input(bytes.Clone(syn))
    if len(sent)!=1{t.Fatal("no mapped SYN")}
    p,ok:=parsePacket(sent[0],0)
    if !ok||p.src!=v||p.dst!=a||!p.verified()||checksum(sum(sent[0][:20],0))!=0{t.Fatal("invalid mapped IP or TCP checksum")}
    mp:=binary.BigEndian.Uint16(p.payload[:2])
    if mp==0||mp==n.port||binary.BigEndian.Uint16(p.payload[2:4])!=n.port{t.Fatal("bad NAT ports")}
    n.input(bytes.Clone(syn))
    if len(sent)!=2||!bytes.Equal(sent[0],sent[1]){t.Fatal("SYN retransmission changed mapping")}
    local,virtual:=netip.AddrPortFrom(a,n.port),netip.AddrPortFrom(v,mp)
    response:=pmtPacket(local,virtual,4567,tcpSyn|tcpAck,nil)
    n.input(response)
    if len(sent)!=3{t.Fatal("no native SYN-ACK translation")}
    p,ok=parsePacket(sent[2],0)
    if !ok||!p.verified()||p.src!=dst.Addr()||p.dst!=a||
        binary.BigEndian.Uint16(p.payload[:2])!=dst.Port()||binary.BigEndian.Uint16(p.payload[2:4])!=src.Port(){t.Fatal("bad reverse tuple")}
    // Preserve payload and sequence, completely independent of TLS data.
    data:=bytes.Repeat([]byte{0x42},1163)
    response=pmtPacket(local,virtual,4568,tcpAck,data)
    n.input(response)
    if len(sent)!=4||!bytes.Equal(sent[3][40:],data)||binary.BigEndian.Uint32(sent[3][24:28])!=4568{t.Fatal("payload/seq changed")}
    // A second destination sharing the application's port is a distinct flow.
    dst2:=netip.MustParseAddrPort("198.51.100.11:443")
    n.input(pmtPacket(src,dst2,555,tcpSyn,nil))
    if len(sent)!=5||binary.BigEndian.Uint16(sent[4][20:22])==mp{t.Fatal("aliased flow")}
    // Unknown reverse port, remote origin, no opening SYN, malformed/fragment
    // are not forwarded, and do not enter the other TCP stack.
    n.input(pmtPacket(local,netip.AddrPortFrom(v,mp^0x8000),1,tcpAck,nil))
    n.input(pmtPacket(netip.MustParseAddrPort("198.51.100.77:1234"),dst,1,tcpSyn,nil))
    n.input(pmtPacket(netip.AddrPortFrom(a,123),dst,1,tcpAck,nil))
    bad:=pmtPacket(src,dst,1,tcpSyn,nil);bad[6]=0x20;n.input(bad)
    if len(sent)!=5{t.Fatal("unconfirmed or fragment forwarded")}
    // A closed original tuple can reconnect, but old generation's synthetic
    // port is not reused or forwarded to the new connection.
    n.reverse[mp].ended=time.Now()
    n.input(pmtPacket(src,dst,999,tcpSyn,nil))
    if len(sent)!=6||binary.BigEndian.Uint16(sent[5][20:22])==mp{t.Fatal("reused old mapping")}
    n.input(pmtPacket(local,virtual,4568,tcpAck,data))
    if len(sent)!=6{t.Fatal("old reverse generation incorrectly forwarded")}
    n.close();n.input(bytes.Clone(syn))
    if len(sent)!=6{t.Fatal("after close")}
}
