"""Apply TAP transport only after the verified 0.4.9 gVisor source recipe."""
import pathlib, shutil
src=pathlib.Path('native-build/xray-tun/proxy/tun')
p=src/'tun_windows.go'
s=p.read_text(encoding='utf-8')
def change(old,new):
 global s
 assert s.count(old)==1,old
 s=s.replace(old,new)
change('adapter  *wintun.Adapter','adapter  *wintun.Adapter\n\ttap *pmtTap')
change('func NewTun(options *Config) (Tun, error) {','''func NewTun(options *Config) (Tun, error) {
    if guid:=os.Getenv("POMOGATOR_TAP_GUID"); guid!="" {
        if !strings.HasPrefix(options.Name,"PmtVpn-") || len(options.Gateway)!=1 || options.Gateway[0]!="198.18.240.1/30" {return nil,errors.New("PMT TAP invalid configuration")}
        tap,luid,err:=openPmtTap(guid,options.Name);if err!=nil{return nil,err}
        fmt.Fprintln(os.Stderr,"PMT_TAP_ACTIVE")
        return &WindowsTun{options:options,tap:tap,luid:luid},nil
    }
''')
change('route.NextHop = netip.IPv4Unspecified()','route.NextHop = netip.IPv4Unspecified()\n\t\t\tif t.tap!=nil {route.NextHop=pmtTapGateway}')
# TAP requires a preferred local address and its connected route. Unlike the
# Wintun path, never flush the interface's connected route before adding gateways.
change('retryTimes++\n\tfor _, family :=','''retryTimes++
    if t.tap!=nil {
        ipif,e:=t.luid.IPInterface(windows.AF_INET)
        if e==nil {ipif.DadTransmits=0;ipif.NLMTU=t.options.MTU;e=ipif.Set()}
        if e==nil {
            local:=netip.MustParseAddr("198.18.240.1")
            row,lookup:=t.luid.IPAddress(local)
            if lookup!=nil || row.DadState!=winipcfg.DadStatePreferred {
                e=t.luid.SetIPAddressesForFamily(windows.AF_INET,addresses)
                if e==nil {
                    deadline:=time.Now().Add(10*time.Second)
                    for {
                        row,lookup=t.luid.IPAddress(local)
                        if lookup==nil && row.DadState==winipcfg.DadStatePreferred {break}
                        if time.Now().After(deadline) {e=windows.ERROR_NOT_FOUND;break}
                        time.Sleep(100*time.Millisecond)
                    }
                }
            }
        }
        if e!=nil {firstErr=errors.New("unable to set TAP ips before routes").Base(e);fmt.Fprintln(os.Stderr,"PMT_TAP_ADDRESS_NOT_READY");if e==windows.ERROR_NOT_FOUND {goto startOver};return firstErr}
    }
\tfor _, family :=''')
change('err = t.luid.SetRoutesForFamily(family, routesData)','''if t.tap!=nil && family==windows.AF_INET {
                err=nil
                for _, route:=range routesData {
                    if !route.Destination.Addr().Is4() {continue}
                    existing,lookup:=t.luid.Route(route.Destination,route.NextHop)
                    if lookup==nil && existing.Metric==route.Metric {continue}
                    err=t.luid.AddRoute(route.Destination,route.NextHop,route.Metric)
                    if err!=nil {
                        var errno syscall.Errno
                        if go_errors.As(err,&errno) {fmt.Fprintf(os.Stderr,"PMT_TAP_ROUTE_ERROR code=%d bits=%d\\n",uint32(errno),route.Destination.Bits())} else {fmt.Fprintln(os.Stderr,"PMT_TAP_ROUTE_ERROR unclassified")}
                        break
                    }
                }
            } else {err = t.luid.SetRoutesForFamily(family, routesData)}''')
change('err = t.luid.SetIPAddressesForFamily(family, addresses)','if t.tap!=nil && family==windows.AF_INET {err=nil} else {err = t.luid.SetIPAddressesForFamily(family, addresses)}')
change('if t.adapter != nil {\n\t\tt.adapter.Close()','if t.tap != nil { _=t.tap.Close() }\n\tif t.adapter != nil {\n\t\tt.adapter.Close()')
change('func (t *WindowsTun) WritePacket(header, payload []byte) error {','''func (t *WindowsTun) WritePacket(header, payload []byte) error {
    if t.tap!=nil {
        err:=t.tap.WritePacket(header,payload)
        if err==nil && pairedLab {if meta,ok:=probeSegment(header,true);ok {meta.mark("tun-submitted")}}
        return err
    }
''')
change('func (t *WindowsTun) ReadPacket(b []byte) ([]byte, error) {','''func (t *WindowsTun) ReadPacket(b []byte) ([]byte, error) {
    if t.tap!=nil {
        p,err:=t.tap.ReadPacket(b);if err==nil && pairedLab {t.trace.fromWindows(p)};return p,err
    }
''')
p.write_text(s,encoding='utf-8',newline='\n')
shutil.copyfile(pathlib.Path(__file__).parent/'tap_pmt_windows.go',src/'tap_pmt_windows.go')
print('TAP packet I/O and next-hop routing added; original Wintun and gVisor paths retained')
