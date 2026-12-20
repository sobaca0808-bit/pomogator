//go:build windows

package tun

import (
 "bytes"
 "context"
 "encoding/binary"
 "fmt"
 "io"
 stdnet "net"
 "net/http"
 "net/http/httptest"
 "net/netip"
 "os"
 "os/exec"
 "strconv"
 "sync"
 "sync/atomic"
 "testing"
 "time"
 "unsafe"

 xnet "github.com/xtls/xray-core/common/net"
 "golang.org/x/sys/windows"
 "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Stand only. Never creates a device or changes a foreign interface.
// The PowerShell harness owns the GUID and PnP lifetime.
type tapControl struct {
 h windows.Handle
 name string
 idx int
 stop atomic.Bool
 mu sync.Mutex
 wg sync.WaitGroup
 tx,rx atomic.Uint64
 syn, synAck, receivedData atomic.Uint64
}
func (d *tapControl) Name()(string,error){return d.name,nil}
func (d *tapControl) Index()(int,error){return d.idx,nil}
func (d *tapControl) begin() bool {d.mu.Lock(); defer d.mu.Unlock(); if d.stop.Load(){return false};d.wg.Add(1);return true}
func (d *tapControl) operation(f func(*windows.Overlapped,*uint32)error)(uint32,error){
 if !d.begin(){return 0,windows.ERROR_HANDLE_EOF};defer d.wg.Done()
 ev,e:=windows.CreateEvent(nil,1,0,nil);if e!=nil{return 0,e};defer windows.CloseHandle(ev)
 ov:=windows.Overlapped{HEvent:ev}; var n uint32
 // Submit under the same lock used by Close, so it cannot miss a pending operation.
 d.mu.Lock();if d.stop.Load(){d.mu.Unlock();return 0,windows.ERROR_HANDLE_EOF};e=f(&ov,&n);d.mu.Unlock()
 if e==windows.ERROR_IO_PENDING {e=windows.GetOverlappedResult(d.h,&ov,&n,true)}
 return n,e
}
func(d *tapControl) control(request uint32,b []byte)error{
 _,e:=d.operation(func(o *windows.Overlapped,n *uint32)error{return windows.DeviceIoControl(d.h,0x220000|(request<<2), &b[0],uint32(len(b)),&b[0],uint32(len(b)),n,o)});return e
}
func(d *tapControl) Start()error{
 // TAP_WIN_IOCTL_CONFIG_TUN: local IPv4, remote network, remote netmask (network byte order).
 if e:=d.control(10,[]byte{198,18,240,1,198,18,240,0,255,255,255,252});e!=nil{return fmt.Errorf("CONFIG_TUN: %w",e)}
 return d.control(6,[]byte{1,0,0,0})
}
func(d *tapControl) Close()error{d.mu.Lock();if d.stop.Swap(true){d.mu.Unlock();return nil};_ = windows.CancelIoEx(d.h,nil);d.mu.Unlock();d.wg.Wait();return windows.CloseHandle(d.h)}
func(d *tapControl) count(p []byte,out bool){
 if len(p)<40||p[0]>>4!=4||p[9]!=6{return};h:=int(p[0]&15)*4;if h<20||len(p)<h+20{return}
 local:=[]byte{198,18,240,1};remote:=[]byte{198,51,100,10};tcp:=p[h:];f:=tcp[13];
 if out&&bytes.Equal(p[12:16],remote)&&bytes.Equal(p[16:20],local)&&binary.BigEndian.Uint16(tcp[:2])==18443 {d.tx.Add(1);if f&0x12==0x12{d.synAck.Add(1)};th:=int(tcp[12]>>4)*4;if th>=20&&len(tcp)>th{d.receivedData.Add(uint64(len(tcp)-th))}}
 if !out&&bytes.Equal(p[12:16],local)&&bytes.Equal(p[16:20],remote)&&binary.BigEndian.Uint16(tcp[2:4])==18443 {d.rx.Add(1);if f&0x12==2{d.syn.Add(1)}}
}
func(d *tapControl) ReadPacket(b []byte)([]byte,error){for{n,e:=d.operation(func(o *windows.Overlapped,n *uint32)error{return windows.ReadFile(d.h,b,n,o)});if e!=nil{return nil,e};if n>0&&b[0]>>4==4{p:=b[:n];d.count(p,false);return p,nil}}}
func(d *tapControl) WritePacket(h,p []byte)error{b:=append(append([]byte(nil),h...),p...);n,e:=d.operation(func(o *windows.Overlapped,n *uint32)error{return windows.WriteFile(d.h,b,n,o)});if e==nil&&n!=uint32(len(b)){return io.ErrShortWrite};if e==nil{d.count(b,true)};return e}

type tapStandHandler struct{backend string; accepts atomic.Uint64}
func(h *tapStandHandler) HandleConnection(c xnet.Conn,d xnet.Destination){
 defer c.Close()
 if d.Network!=xnet.Network_TCP||d.Address.String()!="198.51.100.10"||d.Port!=18443{return}
 h.accepts.Add(1)
 target,e:=stdnet.DialTimeout("tcp4",h.backend,3*time.Second);if e!=nil{return};defer target.Close()
 _=target.SetDeadline(time.Now().Add(12*time.Second))
 if tcp,ok:=target.(*stdnet.TCPConn);ok {go func(){_,_=io.Copy(tcp,c);_=tcp.CloseWrite()}()}
 _,_=io.Copy(c,target)
}

func TestPmtTapStandaloneHTTPS(t *testing.T){
 guid:=os.Getenv("PMT_TAP_GUID");idx,e:=strconv.Atoi(os.Getenv("PMT_TAP_INDEX"));if e!=nil||guid==""{t.Fatal("Requires stand-owned TAP")}
 path,e:=windows.UTF16PtrFromString(`\\.\Global\`+guid+`.tap`);if e!=nil{t.Fatal(e)}
 h,e:=windows.CreateFile(path,windows.GENERIC_READ|windows.GENERIC_WRITE,0,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OVERLAPPED,0);if e!=nil{t.Fatal(e)}
 tap:=&tapControl{h:h,idx:idx,name:os.Getenv("PMT_TAP_NAME")};defer tap.Close()
 if e=tap.Start();e!=nil{t.Fatalf("TAP media/config: %v",e)};t.Log("TAP_MEDIA_CONFIG_OK")
 g,e:=windows.GUIDFromString(guid);if e!=nil{t.Fatalf("GUID parse: %v",e)}
 luid,e:=winipcfg.LUIDFromGUID(&g);if e!=nil{t.Fatalf("GUID to LUID: %v",e)}
 deadline:=time.Now().Add(15*time.Second)
 for {
  row,e:=luid.Interface()
  if e==nil&&row.Alias()==tap.name {idx=int(row.InterfaceIndex);tap.idx=idx;break}
  if time.Now().After(deadline){t.Fatalf("interface not ready: %v",e)};time.Sleep(200*time.Millisecond)
 }
 t.Logf("TAP_INTERFACE_READY index=%d",idx)
 for {
  ipif,err:=luid.IPInterface(windows.AF_INET)
  if err==nil{ipif.DadTransmits=0;ipif.NLMTU=1400;err=ipif.Set()}
  if err==nil{e=luid.SetIPAddressesForFamily(windows.AF_INET,[]netip.Prefix{netip.MustParsePrefix("198.18.240.1/30")})}else{e=err}
  if e==nil{break};if time.Now().After(deadline){t.Fatalf("SetIPAddresses: %v",e)};time.Sleep(200*time.Millisecond)
 }
 t.Log("TAP_ADDRESS_SET")
 deadline=time.Now().Add(10*time.Second)
 for {e=exec.Command("powershell.exe","-NoProfile","-NonInteractive","-Command",fmt.Sprintf("if (@(Get-NetIPAddress -InterfaceIndex %d -IPAddress 198.18.240.1 -ErrorAction SilentlyContinue | Where-Object AddressState -eq Preferred).Count -ne 1) {exit 1}",idx)).Run();if e==nil{break};if time.Now().After(deadline){t.Fatalf("TAP address not ready: %v",e)};time.Sleep(200*time.Millisecond)}
 t.Log("TAP_ADDRESS_PREFERRED")
 deadline=time.Now().Add(10*time.Second)
 for {e=luid.SetRoutesForFamily(windows.AF_INET,[]*winipcfg.RouteData{{Destination:netip.MustParsePrefix("198.51.100.10/32"),NextHop:netip.MustParseAddr("198.18.240.2"),Metric:1}});if e==nil{break};if time.Now().After(deadline){t.Fatalf("SetRoutes: %v",e)};time.Sleep(200*time.Millisecond)}
 t.Log("TAP_ROUTE_SET")
 target:=netip.MustParseAddr("198.51.100.10");sa:=windows.RawSockaddrInet4{Family:windows.AF_INET,Addr:target.As4()};var best uint32
 proc:=windows.NewLazySystemDLL("iphlpapi.dll").NewProc("GetBestInterfaceEx");r,_,_:=proc.Call(uintptr(unsafe.Pointer(&sa)),uintptr(unsafe.Pointer(&best)));if r!=0||best!=uint32(idx){t.Fatalf("Route not TAP: result=%d best=%d owned=%d",r,best,idx)}
 t.Logf("TAP_ROUTE_CONFIRMED index=%d",idx)
 body:=bytes.Repeat([]byte("x"),1265)
 server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.WriteHeader(200);_,_=w.Write(body)}));defer server.Close()
 handler:=&tapStandHandler{backend:server.Listener.Addr().String()}
 stack,e:=NewStack(context.Background(),StackOptions{Tun:tap,MTU:1400,Addresses:[]netip.Addr{netip.MustParseAddr("198.18.240.1")},IdleTimeout:30*time.Second},handler);if e!=nil{t.Fatal(e)};defer stack.Close()
 if e=stack.Start();e!=nil{t.Fatal(e)}
 certcfg:=server.Client().Transport.(*http.Transport).TLSClientConfig.Clone();certcfg.ServerName="example.com"
 if certcfg.InsecureSkipVerify{t.Fatal("insecure TLS not permitted")}
 tr:=&http.Transport{TLSClientConfig:certcfg,DisableKeepAlives:true,DialContext:func(ctx context.Context,network,addr string)(stdnet.Conn,error){d:=stdnet.Dialer{LocalAddr:&stdnet.TCPAddr{IP:stdnet.ParseIP("198.18.240.1")},Timeout:6*time.Second};c,e:=d.DialContext(ctx,"tcp4","198.51.100.10:18443");if e==nil{t.Logf("TAP_SOCKET %s -> %s",c.LocalAddr(),c.RemoteAddr())};return c,e}}
 defer tr.CloseIdleConnections();client:=http.Client{Transport:tr,Timeout:12*time.Second}
 defer func(){t.Logf("TAP_METADATA outgoing=%d incoming=%d SYN=%d SYNACK=%d TCP_payload_submitted=%d accepted=%d",tap.rx.Load(),tap.tx.Load(),tap.syn.Load(),tap.synAck.Load(),tap.receivedData.Load(),handler.accepts.Load())}()
 res,e:=client.Get("https://example.com:18443/");if e!=nil{t.Fatal(e)};defer res.Body.Close();actual,e:=io.ReadAll(res.Body);if e!=nil||res.StatusCode!=200||!bytes.Equal(actual,body)||res.TLS==nil||len(res.TLS.VerifiedChains)==0||handler.accepts.Load()!=1||tap.syn.Load()==0||tap.synAck.Load()==0||tap.receivedData.Load()==0{t.Fatalf("TLS/TAP acceptance failed: HTTP %d bytes %d error %v",res.StatusCode,len(actual),e)}
 t.Logf("TAP_TLS_OK HTTP=%d body=%d certificate_verified=true",res.StatusCode,len(actual))
}
