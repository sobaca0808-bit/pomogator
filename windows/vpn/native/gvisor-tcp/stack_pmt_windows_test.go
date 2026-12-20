//go:build windows

package tun

import (
    "bytes"
    "context"
    "io"
    "net/netip"
    "testing"
    "time"
    "github.com/xtls/xray-core/common/net"
)

type pmtEchoHandler struct {}
func (pmtEchoHandler) HandleConnection(c net.Conn,_ net.Destination) {
    defer c.Close()
    _,_ = io.Copy(c,c)
}

// Real gVisor TCP endpoint and raw IP packets on a fake TUN link. Exercise
// handshake, segmented writes, acknowledgements and sequential connections.
func TestPmtGVisorTCP(t *testing.T) {
    near,far:=newLink(),newLink()
    to:=func(l *link)func([]byte){return func(b []byte){select{case l.in<-b:case <-l.done:default:}}}
    near.out,far.out=to(far),to(near)
    server,err:=newInboundStack(context.Background(),StackOptions{Tun:far,MTU:1400},pmtEchoHandler{},"PmtVpn-Test")
    if err!=nil{t.Fatal(err)}
    if server.(*stack).tcpAlternate==nil{t.Fatal("gVisor was not selected")}
    if err=server.Start();err!=nil{t.Fatal(err)}
    defer func(){server.Close();far.Close()}()
    client:=newDialStack(t,near,"10.0.0.1")
    for _,size:=range []int{1163,1265,65536} {
        ctx,cancel:=context.WithTimeout(context.Background(),8*time.Second)
        c,err:=client.DialTCP(ctx,netip.MustParseAddrPort("10.0.0.2:443"))
        cancel()
        if err!=nil{t.Fatal(err)}
        data:=bytes.Repeat([]byte{0x42},size)
        result:=make(chan error,1)
        go func(){
            w:=make(chan error,1)
            go func(){_,e:=c.Write(data);w<-e}()
            response:=make([]byte,len(data))
            _,e:=io.ReadFull(c,response)
            if e==nil { e=<-w }
            if e==nil && !bytes.Equal(response,data){e=io.ErrUnexpectedEOF}
            result<-e
        }()
        select{
        case err=<-result:
        case <-time.After(12*time.Second):err=context.DeadlineExceeded
        }
        c.Close()
        if err!=nil{t.Fatal(size,err)}
    }
    server.Close() // idempotent alternative cleanup
}
