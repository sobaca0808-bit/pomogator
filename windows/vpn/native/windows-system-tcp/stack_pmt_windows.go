//go:build windows

package tun

// System TCP translation for Pomogator's owned IPv4 Wintun. Both ends of
// the local TCP handshake are ordinary Windows sockets. This is not a second
// userspace TCP implementation: only IP addresses/ports/checksums are mapped.
// No firewall allowances, driver installation, new adapter or route changes.
import (
    "context"
    "encoding/binary"
    "fmt"
    "math/rand/v2"
    "net"
    "net/netip"
    "os"
    "strings"
    "sync"
    "syscall"
    "time"
    "unsafe"

    "github.com/xtls/xray-core/common/errors"
    xnet "github.com/xtls/xray-core/common/net"
    "golang.org/x/sys/windows"
    "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const (
    pmtFirstPort = 16384
    pmtPortCount = 65536-pmtFirstPort
    pmtTimeWait = 4*time.Minute
    pmtOpeningTimeout = 2*time.Minute
)

type pmtNatEntry struct {
    tuple flow
    port uint16
    syn uint32
    last time.Time
    ended time.Time
    conn *net.TCPConn
    accepted bool
}

type pmtSystemTCP struct {
    mu sync.Mutex
    tun Tun
    local, peer netip.Addr
    listener *net.TCPListener
    port uint16
    index int
    next uint32
    forward map[flow]*pmtNatEntry
    reverse map[uint16]*pmtNatEntry
    sweepAt time.Time
    done chan struct{}
    stopped bool
    logs int
    handler ConnectionHandler
}

type pmtSystemStack struct {
    *stack
    nat *pmtSystemTCP
    tun *WindowsTun
}
func (*pmtSystemStack) startAfterTun() {}

func newPmtNat(t Tun,local,peer netip.Addr,h ConnectionHandler)*pmtSystemTCP {
    return &pmtSystemTCP{tun:t,local:local,peer:peer,handler:h,
        next:rand.Uint32()%pmtPortCount,forward:make(map[flow]*pmtNatEntry),reverse:make(map[uint16]*pmtNatEntry)}
}

var pmtBestInterface = windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetBestInterfaceEx")
func (n *pmtSystemTCP) checkRoute() error {
    sa:=windows.RawSockaddrInet4{Family:windows.AF_INET,Addr:n.peer.As4()}
    var idx uint32
    rc,_,_:=pmtBestInterface.Call(uintptr(unsafe.Pointer(&sa)),uintptr(unsafe.Pointer(&idx)))
    if rc!=0 || idx!=uint32(n.index) {return errors.New("PMT_SYSTEM_TCP_PEER_ROUTE_UNKNOWN")}
    return nil
}

// Start only after the existing Wintun transaction has assigned its address
// and routes. The listener binds exclusively to the address of that adapter.
func (s *pmtSystemStack) Start() error {
    n:=s.nat
    idx,err:=s.tun.Index()
    if err!=nil || idx<=0{return errors.New("PMT_SYSTEM_TCP_INTERFACE_UNKNOWN").Base(err)}
    row,err:=s.tun.luid.IPAddress(n.local)
    if err!=nil || row.DadState!=winipcfg.DadStatePreferred{return errors.New("PMT_SYSTEM_TCP_ADDRESS_NOT_READY").Base(err)}
    n.index=idx
    if err=n.checkRoute();err!=nil{return err}
    iface,err:=net.InterfaceByIndex(idx)
    if err!=nil{return err}
    lc:=net.ListenConfig{Control:func(network,address string,c syscall.RawConn)error {
        var bind error
        e:=c.Control(func(fd uintptr){bind=setinterface("tcp4",address,fd,iface)})
        return errors.Combine(e,bind)
    }}
    l,err:=lc.Listen(s.ctx,"tcp4",net.JoinHostPort(n.local.String(),"0"))
    if err!=nil{return errors.New("PMT_SYSTEM_TCP_LISTENER_FAILED").Base(err)}
    tcp,ok:=l.(*net.TCPListener)
    if !ok{_ = l.Close();return errors.New("PMT_SYSTEM_TCP_LISTENER_TYPE_UNKNOWN")}
    addr:=tcp.Addr().(*net.TCPAddr).AddrPort()
    if addr.Addr().Unmap()!=n.local || addr.Port()==0{_ = l.Close();return errors.New("PMT_SYSTEM_TCP_LISTENER_ADDRESS_UNKNOWN")}
    n.listener,n.port,n.done=tcp,addr.Port(),make(chan struct{})
    go n.acceptLoop(iface)
    fmt.Fprintln(os.Stderr,"PMT_TCP_STACK windows-system")
    return s.stack.Start()
}

func newInboundStack(ctx context.Context,o StackOptions,h ConnectionHandler,name string)(Stack,error) {
    base,err:=NewStack(ctx,o,h)
    if err!=nil{return nil,err}
    if !strings.HasPrefix(name,"PmtVpn-"){return base,nil}
    raw,ok:=o.Tun.(*WindowsTun)
    if !ok||h==nil||len(raw.options.Gateway)!=1{_ = base.Close();return nil,errors.New("PMT_SYSTEM_TCP_UNSUPPORTED_TUN")}
    p,err:=netip.ParsePrefix(raw.options.Gateway[0])
    // Use the owned /30, not a hardcoded lab IP. The second usable address
    // is virtual; do not assign it to Windows or any physical interface.
    if err!=nil||!p.Addr().Is4()||p.Bits()!=30||p.Addr()!=p.Masked().Addr().Next(){_ = base.Close();return nil,errors.New("PMT_SYSTEM_TCP_UNSUPPORTED_SUBNET")}
    s:=base.(*stack)
    if s.segmenter!=nil{_ = base.Close();return nil,errors.New("PMT_SYSTEM_TCP_PACKET_TUN_REQUIRED")}
    nat:=newPmtNat(o.Tun,p.Addr(),p.Addr().Next(),h)
    s.tcpAlternate=nat
    return &pmtSystemStack{stack:s,nat:nat,tun:raw},nil
}

func (n *pmtSystemTCP) remove(m *pmtNatEntry){
    if n.forward[m.tuple]==m{delete(n.forward,m.tuple)}
    delete(n.reverse,m.port)
}
func (n *pmtSystemTCP) sweep(now time.Time) {
    if now.Before(n.sweepAt){return}
    n.sweepAt=now.Add(30*time.Second)
    for _,m:=range n.reverse{
        if (!m.ended.IsZero() && now.Sub(m.ended)>=pmtTimeWait)||
           (!m.accepted && now.Sub(m.last)>=pmtOpeningTimeout){
            n.remove(m)
        }
    }
}
func (n *pmtSystemTCP) allocate(f flow,seq uint32,now time.Time)*pmtNatEntry {
    for range pmtPortCount {
        port:=uint16(pmtFirstPort+n.next%pmtPortCount)
        n.next=(n.next+1)%pmtPortCount
        if n.reverse[port]!=nil||port==n.port{continue}
        m:=&pmtNatEntry{tuple:f,port:port,syn:seq,last:now}
        n.forward[f],n.reverse[port]=m,m
        return m
    }
    return nil
}

// rewrite a complete IPv4 TCP packet, retaining sequence space, flags,
// options, payload and IP options. Both checksums are recalculated.
func pmtRewrite(b []byte,src,dst netip.AddrPort) {
    h:=int(b[0]&15)*4
    a,d:=src.Addr().As4(),dst.Addr().As4()
    copy(b[12:16],a[:]);copy(b[16:20],d[:])
    t:=b[h:]
    binary.BigEndian.PutUint16(t[:2],src.Port())
    binary.BigEndian.PutUint16(t[2:4],dst.Port())
    t[16],t[17]=0,0
    binary.BigEndian.PutUint16(t[16:18],transportChecksum(b[:20],protoTCP,t,nil))
    b[10],b[11]=0,0
    binary.BigEndian.PutUint16(b[10:12],checksum(sum(b[:h],0)))
}

// TCP only. Unsupported/fragmented TCP cannot fall through to the old stack.
// Accepted mappings require a SYN from the owned interface and a matching
// exact 4-tuple. No PID-only or port-only forward lookup.
func(n *pmtSystemTCP) input(b []byte){
    if len(b)<40 || b[0]>>4!=4{return}
    p,ok:=parsePacket(b,0)
    if !ok || p.proto!=protoTCP || p.fragment || p.src!=n.local{return}
    h:=int(b[0]&15)*4
    total:=int(binary.BigEndian.Uint16(b[2:4]))
    if h<20||h+20>total||total>len(b){return}
    b=b[:total]
    t:=b[h:]
    th:=int(t[12]>>4)*4
    if th<20||th>len(t){return}
    src,dst:=netip.AddrPortFrom(p.src,binary.BigEndian.Uint16(t[:2])),netip.AddrPortFrom(p.dst,binary.BigEndian.Uint16(t[2:4]))
    if src.Port()==0||dst.Port()==0{return}

    n.mu.Lock()
    defer n.mu.Unlock()
    if n.stopped||n.port==0{return}
    now:=time.Now()
    n.sweep(now)
    var mappedSrc,mappedDst netip.AddrPort
    if src.Port()==n.port && dst.Addr()==n.peer {
        // Windows generates the local listener packet. Only this exact
        // synthetic pair can match; retired generations are rejected.
        m:=n.reverse[dst.Port()]
        if m==nil||n.forward[m.tuple]!=m{return}
        m.last=now
        mappedSrc,mappedDst=m.tuple.dst,m.tuple.src
    }else{
        // Never translate traffic addressed to the private NAT endpoints,
        // multicast, loopback, or unspecified destinations.
        if dst.Addr()==n.peer||dst.Addr()==n.local||!dst.Addr().IsGlobalUnicast()||src.Port()==n.port{return}
        f:=flow{src:src,dst:dst}
        m:=n.forward[f]
        initial:=t[13]&(tcpSyn|tcpAck|tcpRst|tcpFin)==tcpSyn
        seq:=binary.BigEndian.Uint32(t[4:8])
        if m==nil {
            if !initial{return}
            m=n.allocate(f,seq,now)
        }else if initial && m.syn!=seq {
            // Reuse of the same original 4-tuple is allowed only after the
            // previous stream ended. Its assigned synthetic port stays
            // quarantined; reverse packets from the old generation drop.
            if m.ended.IsZero(){return}
            m=n.allocate(f,seq,now)
        }
        if m==nil{return}
        m.last=now
        mappedSrc=netip.AddrPortFrom(n.peer,m.port)
        mappedDst=netip.AddrPortFrom(n.local,n.port)
    }
    pmtRewrite(b,mappedSrc,mappedDst)
    // Packet memory belongs to the existing read loop; WritePacket copies it.
    if err:=n.tun.WritePacket(b,nil);err!=nil && n.logs<32{
        n.logs++
        fmt.Fprintln(os.Stderr,"PMT_SYSTEM_TCP packet-write-error")
    }
}

// The dispatcher's source and destination remain those of the application's
// original connection, rather than the synthetic NAT pair.
type pmtNativeConn struct {
    net.Conn
    src,dst netip.AddrPort
}
func (c *pmtNativeConn) RemoteAddr()net.Addr{return net.TCPAddrFromAddrPort(c.src)}
func (c *pmtNativeConn) LocalAddr()net.Addr{return net.TCPAddrFromAddrPort(c.dst)}
func (c *pmtNativeConn) CloseWrite()error{return c.Conn.(*net.TCPConn).CloseWrite()}
func (c *pmtNativeConn) CloseRead()error{return c.Conn.(*net.TCPConn).CloseRead()}

func (n *pmtSystemTCP) acceptLoop(iface *net.Interface){
    defer close(n.done)
    for {
        c,err:=n.listener.AcceptTCP()
        if err!=nil{return}
        remote:=c.RemoteAddr().(*net.TCPAddr).AddrPort()
        local:=c.LocalAddr().(*net.TCPAddr).AddrPort()
        n.mu.Lock()
        m:=n.reverse[remote.Port()]
        if n.stopped||remote.Addr().Unmap()!=n.peer||local.Addr().Unmap()!=n.local||
            local.Port()!=n.port||m==nil||n.forward[m.tuple]!=m||m.accepted{
            n.mu.Unlock();_ = c.Close();continue
        }
        // Pin the accepted socket to the same adapter; do not send a
        // synthetic-source packet through another network interface.
        conn,er:=c.SyscallConn()
        if er==nil{
            var bind error
            er=conn.Control(func(fd uintptr){bind=setinterface("tcp4","",fd,iface)})
            if er==nil{er=bind}
        }
        if er!=nil{n.mu.Unlock();_ = c.Close();continue}
        m.accepted,m.conn=true,c
        if n.logs<32{
            n.logs++
            fmt.Fprintln(os.Stderr,"PMT_FLOW",m.tuple.src.Port(),"system-accept")
        }
        n.mu.Unlock()
        go func(m *pmtNatEntry,c *net.TCPConn){
            defer func(){
                _ = c.Close()
                n.mu.Lock()
                m.conn=nil
                m.ended=time.Now()
                n.mu.Unlock()
            }()
            n.handler.HandleConnection(&pmtNativeConn{Conn:c,src:m.tuple.src,dst:m.tuple.dst},
                xnet.TCPDestination(xnet.IPAddress(m.tuple.dst.Addr().AsSlice()),xnet.Port(m.tuple.dst.Port())))
        }(m,c)
    }
}

func(n *pmtSystemTCP) close(){
    n.mu.Lock()
    if n.stopped{n.mu.Unlock();return}
    n.stopped=true
    l,done:=n.listener,n.done
    conns:=make([]*net.TCPConn,0)
    for _,m:=range n.reverse{if m.conn!=nil{conns=append(conns,m.conn)}}
    n.mu.Unlock()
    if l!=nil{_ = l.Close()}
    for _,c:=range conns{_ = c.Close()}
    if done!=nil{<-done}
}
