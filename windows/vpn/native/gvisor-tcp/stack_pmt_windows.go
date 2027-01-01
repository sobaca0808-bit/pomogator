//go:build windows

package tun

// Keep Wintun, route/DNS setup and the UDP/ICMP implementation unchanged.
// Only inbound TCP on Pomogator's owned Wintun uses the pinned gVisor netstack.
import (
    "context"
    "fmt"
    "os"
    "strings"
    "sync"
    "sync/atomic"

    "github.com/xtls/xray-core/common/errors"
    "github.com/xtls/xray-core/common/net"
    "gvisor.dev/gvisor/pkg/buffer"
    "gvisor.dev/gvisor/pkg/tcpip"
    "gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
    "gvisor.dev/gvisor/pkg/tcpip/header"
    "gvisor.dev/gvisor/pkg/tcpip/link/channel"
    "gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
    "gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
    gs "gvisor.dev/gvisor/pkg/tcpip/stack"
    "gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
    "gvisor.dev/gvisor/pkg/waiter"
)

const pmtNIC tcpip.NICID = 1

// channel.Endpoint supplies inbound dispatch and the link interface. Outbound
// writes go directly to the existing Wintun, not a second adapter or socket.
// Only RX checksum offload is advertised, as the previous local stack also
// trusts locally generated checksums. gVisor computes outbound checksums.
type pmtLink struct {
    *channel.Endpoint
    tun Tun
    closed atomic.Bool
}

func (l *pmtLink) Capabilities() gs.LinkEndpointCapabilities {
    return l.Endpoint.Capabilities() | gs.CapabilityRXChecksumOffload
}

func (l *pmtLink) WritePackets(pks gs.PacketBufferList) (int, tcpip.Error) {
    n := 0
    for _, p := range pks.AsSlice() {
        if l.closed.Load() { return n, &tcpip.ErrAborted{} }
        v := p.ToView()
        err := l.tun.WritePacket(v.AsSlice(), nil)
        v.Release()
        if err != nil { return n, &tcpip.ErrAborted{} }
        n++
    }
    return n, nil
}

type pmtTCP struct {
    mu sync.Mutex
    link *pmtLink
    ip *gs.Stack
}

func (g *pmtTCP) input(b []byte) {
    g.mu.Lock()
    defer g.mu.Unlock()
    if g.link.closed.Load() { return }
    // ReadPacket reuses the incoming slice. Give the stack its own buffer.
    p := gs.NewPacketBuffer(gs.PacketBufferOptions{Payload:buffer.MakeWithData(b)})
    defer p.DecRef()
    proto := header.IPv4ProtocolNumber
    if b[0] >> 4 == 6 { proto = header.IPv6ProtocolNumber }
    g.link.InjectInbound(proto, p)
}

func (g *pmtTCP) close() {
    g.mu.Lock()
    if g.link.closed.Swap(true) { g.mu.Unlock(); return }
    g.mu.Unlock()
    g.link.Attach(nil)
    g.ip.Close()
    for _, ep := range g.ip.CleanupEndpoints() { ep.Abort() }
    g.link.Close()
}

func newPmtTCP(ctx context.Context, o StackOptions, handler ConnectionHandler) (*pmtTCP,error) {
    l := &pmtLink{Endpoint:channel.New(1,o.MTU,""),tun:o.Tun}
    ip := gs.New(gs.Options{
        NetworkProtocols:[]gs.NetworkProtocolFactory{ipv4.NewProtocol,ipv6.NewProtocol},
        TransportProtocols:[]gs.TransportProtocolFactory{tcp.NewProtocol},
        HandleLocal:false,
    })
    g := &pmtTCP{link:l,ip:ip}
    fail := func(err tcpip.Error) (*pmtTCP,error) { g.close(); return nil,errors.New("PMT gVisor TCP initialization: ",err.String()) }
    if err := ip.CreateNIC(pmtNIC,l); err != nil { return fail(err) }
    ip.SetRouteTable([]tcpip.Route{
        {Destination:header.IPv4EmptySubnet,NIC:pmtNIC},
        {Destination:header.IPv6EmptySubnet,NIC:pmtNIC},
    })
    if err:=ip.SetSpoofing(pmtNIC,true);err!=nil{return fail(err)}
    if err:=ip.SetPromiscuousMode(pmtNIC,true);err!=nil{return fail(err)}
    // Match Xray's previous gVisor configuration, including its fix for
    // high-load RACK/TLP stalls. Do not silently ignore unsupported options.
    sack:=tcpip.TCPSACKEnabled(true)
    if err:=ip.SetTransportProtocolOption(tcp.ProtocolNumber,&sack);err!=nil{return fail(err)}
    moderate:=tcpip.TCPModerateReceiveBufferOption(true)
    if err:=ip.SetTransportProtocolOption(tcp.ProtocolNumber,&moderate);err!=nil{return fail(err)}
    recovery:=tcpip.TCPRecovery(0)
    if err:=ip.SetTransportProtocolOption(tcp.ProtocolNumber,&recovery);err!=nil{return fail(err)}
    forwarder:=tcp.NewForwarder(ip,0,1024,func(r *tcp.ForwarderRequest){
        go func(){
            var wq waiter.Queue
            id:=r.ID()
            ep,err:=r.CreateEndpoint(&wq)
            if err!=nil {r.Complete(true);return}
            r.Complete(false)
            defer ep.Close()
            if l.closed.Load(){return}
            ep.SocketOptions().SetKeepAlive(false)
            conn:=gonet.NewTCPConn(&wq,ep)
            handler.HandleConnection(conn,net.TCPDestination(net.IPAddress(id.LocalAddress.AsSlice()),net.Port(id.LocalPort)))
        }()
    })
    ip.SetTransportProtocolHandler(tcp.ProtocolNumber,forwarder.HandlePacket)
    return g,nil
}

func newInboundStack(ctx context.Context,o StackOptions,h ConnectionHandler,name string)(Stack,error) {
    base,err:=NewStack(ctx,o,h)
    if err!=nil{return nil,err}
    if !strings.HasPrefix(name,"PmtVpn-"){return base,nil}
    s:=base.(*stack)
    if s.segmenter!=nil { _=base.Close(); return nil,errors.New("PMT gVisor requires a packet-oriented Wintun") }
    alt,err:=newPmtTCP(ctx,o,h)
    if err!=nil { _=base.Close();return nil,err }
    s.tcpAlternate=alt
    fmt.Fprintln(os.Stderr,"PMT_TCP_STACK gvisor")
    return s,nil
}
