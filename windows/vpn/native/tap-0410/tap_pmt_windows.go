//go:build windows

package tun

// TAP-Windows6 IPv4 TUN packet transport. The privileged helper creates,
// attests and records the exact device before passing its GUID to this process.
import (
 "fmt"
 "io"
 "net/netip"
 "sync"
 "sync/atomic"
 "golang.org/x/sys/windows"
 "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

type pmtTap struct {
 h windows.Handle
 name string
 idx int
 stop atomic.Bool
 mu sync.Mutex
 wg sync.WaitGroup
}
func (d *pmtTap) Name()(string,error){return d.name,nil}
func (d *pmtTap) Index()(int,error){return d.idx,nil}
func (d *pmtTap) begin() bool {d.mu.Lock(); defer d.mu.Unlock(); if d.stop.Load(){return false};d.wg.Add(1);return true}
func (d *pmtTap) operation(f func(*windows.Overlapped,*uint32)error)(uint32,error){
 if !d.begin(){return 0,windows.ERROR_HANDLE_EOF};defer d.wg.Done()
 ev,e:=windows.CreateEvent(nil,1,0,nil);if e!=nil{return 0,e};defer windows.CloseHandle(ev)
 ov:=windows.Overlapped{HEvent:ev}; var n uint32
 // Submit under the same lock used by Close, so it cannot miss a pending operation.
 d.mu.Lock();if d.stop.Load(){d.mu.Unlock();return 0,windows.ERROR_HANDLE_EOF};e=f(&ov,&n);d.mu.Unlock()
 if e==windows.ERROR_IO_PENDING {e=windows.GetOverlappedResult(d.h,&ov,&n,true)}
 return n,e
}
func(d *pmtTap) control(request uint32,b []byte)error{
 _,e:=d.operation(func(o *windows.Overlapped,n *uint32)error{return windows.DeviceIoControl(d.h,0x220000|(request<<2), &b[0],uint32(len(b)),&b[0],uint32(len(b)),n,o)});return e
}
func(d *pmtTap) Start()error{
 // TAP_WIN_IOCTL_CONFIG_TUN: local IPv4, remote network, remote netmask (network byte order).
 if e:=d.control(10,[]byte{198,18,240,1,198,18,240,0,255,255,255,252});e!=nil{return fmt.Errorf("CONFIG_TUN: %w",e)}
 return d.control(6,[]byte{1,0,0,0})
}
func(d *pmtTap) Close()error{d.mu.Lock();if d.stop.Swap(true){d.mu.Unlock();return nil};_ = windows.CancelIoEx(d.h,nil);d.mu.Unlock();d.wg.Wait();return windows.CloseHandle(d.h)}

func openPmtTap(guidText,name string)(*pmtTap,winipcfg.LUID,error){
 guid,e:=windows.GUIDFromString(guidText);if e!=nil{return nil,0,e}
 luid,e:=winipcfg.LUIDFromGUID(&guid);if e!=nil{return nil,0,e}
 row,e:=luid.Interface();if e!=nil{return nil,0,e}
 if row.Alias()!=name{return nil,0,fmt.Errorf("PMT TAP adapter name/GUID mismatch")}
 path,e:=windows.UTF16PtrFromString(`\\.\Global\`+guid.String()+`.tap`);if e!=nil{return nil,0,e}
 h,e:=windows.CreateFile(path,windows.GENERIC_READ|windows.GENERIC_WRITE,0,nil,windows.OPEN_EXISTING,windows.FILE_FLAG_OVERLAPPED,0);if e!=nil{return nil,0,e}
 tap:=&pmtTap{h:h,name:name,idx:int(row.InterfaceIndex)}
 if e=tap.Start();e!=nil{_ = tap.Close();return nil,0,e}
 return tap,luid,nil
}
func(d *pmtTap) ReadPacket(b []byte)([]byte,error){for{n,e:=d.operation(func(o *windows.Overlapped,n *uint32)error{return windows.ReadFile(d.h,b,n,o)});if e!=nil{return nil,e};if n>=20&&b[0]>>4==4{return b[:n],nil}}}
func(d *pmtTap) WritePacket(h,p []byte)error{b:=append(append(make([]byte,0,len(h)+len(p)),h...),p...);if len(b)<20||b[0]>>4!=4{return fmt.Errorf("PMT TAP IPv4 required")};n,e:=d.operation(func(o *windows.Overlapped,n *uint32)error{return windows.WriteFile(d.h,b,n,o)});if e==nil&&n!=uint32(len(b)){return io.ErrShortWrite};return e}
var pmtTapGateway=netip.MustParseAddr("198.18.240.2")
