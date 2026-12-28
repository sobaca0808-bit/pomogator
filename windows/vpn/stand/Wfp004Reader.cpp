// Read-only WFP filter inspection for isolated experiment 004.
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <rpc.h>
#include <objbase.h>
#include <initguid.h>
#include <fwpmu.h>
#include <iphlpapi.h>
#include <iostream>
#include <string>
#include <cwchar>
#include <cstring>
#pragma comment(lib,"fwpuclnt.lib")
#pragma comment(lib,"iphlpapi.lib")
#pragma comment(lib,"ole32.lib")
static std::wstring gs(const GUID& g) { wchar_t b[40]{}; StringFromGUID2(g,b,40); return b; }
static bool eq(const GUID& a,const GUID& b) { return IsEqualGUID(a,b); }
static void printFilter(const FWPM_FILTER0* f,UINT64 luid) {
    const wchar_t* name=f->displayData.name?f->displayData.name:L"UNKNOWN";
    const bool xray=wcsncmp(name,L"Xray TUN:",9)==0;
    std::wcout<<L"WFP004_NATIVE_FILTER id="<<f->filterId<<L" name="<<name
        <<L" layer="<<gs(f->layerKey)<<L" provider="<<(f->providerKey?gs(*f->providerKey):L"NONE")
        <<L" action=0x"<<std::hex<<f->action.type<<std::dec
        <<L" conditions="<<f->numFilterConditions<<L" weight=";
    if(f->weight.type==FWP_UINT8)std::wcout<<(unsigned)f->weight.uint8;else std::wcout<<L"OTHER";
    unsigned local=0,next=0;
    for(UINT32 i=0;i<f->numFilterConditions;i++){
        const auto& c=f->filterCondition[i];
        if(eq(c.fieldKey,FWPM_CONDITION_IP_LOCAL_INTERFACE)||eq(c.fieldKey,FWPM_CONDITION_IP_NEXTHOP_INTERFACE)
          ||eq(c.fieldKey,FWPM_CONDITION_IP_ARRIVAL_INTERFACE)){
            auto key=eq(c.fieldKey,FWPM_CONDITION_IP_LOCAL_INTERFACE)?L"LOCAL":eq(c.fieldKey,FWPM_CONDITION_IP_NEXTHOP_INTERFACE)?L"NEXTHOP":L"ARRIVAL";
            std::wcout<<L" "<<key<<L"=";
            if(c.conditionValue.type==FWP_UINT64 && c.conditionValue.uint64){
                auto n=*c.conditionValue.uint64;std::wcout<<n<<L" match="<<c.matchType;
                if(luid && n==luid && c.matchType==FWP_MATCH_EQUAL){
                    if(eq(c.fieldKey,FWPM_CONDITION_IP_LOCAL_INTERFACE))local++;
                    if(eq(c.fieldKey,FWPM_CONDITION_IP_NEXTHOP_INTERFACE))next++;
                }
            }else std::wcout<<L"UNKNOWN type="<<c.conditionValue.type;
        }
    }
    std::wcout<<L" BOTH_MATCH="<<(local==1&&next==1?L"True":L"False")<<L" Xray="<<(xray?L"True":L"False")<<std::endl;
}

static bool v4(const wchar_t* in,UINT32& value){
    unsigned a,b,c,d; wchar_t extra;
    if(swscanf_s(in,L"%u.%u.%u.%u%c",&a,&b,&c,&d,&extra,1)!=4||a>255||b>255||c>255||d>255)return false;
    value=(a<<24)|(b<<16)|(c<<8)|d;return true;
}
static ULONGLONG ftv(FILETIME f){ULARGE_INTEGER u{};u.LowPart=f.dwLowDateTime;u.HighPart=f.dwHighDateTime;return u.QuadPart;}
static FILETIME ft(ULONGLONG x){ULARGE_INTEGER u{};u.QuadPart=x;return FILETIME{u.LowPart,u.HighPart};}
// Historical read while the owned filters still exist. No policy, auditing, or capture changes.
static DWORD events(HANDLE h,int argc,wchar_t**argv){
    if(argc!=7)return ERROR_INVALID_PARAMETER;
    UINT32 source=0,peer=0;if(!v4(argv[2],source)||!v4(argv[3],peer))return ERROR_INVALID_PARAMETER;
    ULONGLONG start=_wcstoui64(argv[5],nullptr,10),end=_wcstoui64(argv[6],nullptr,10);
    if(!start||end<start||end-start>600000000ULL)return ERROR_INVALID_PARAMETER;
    FWP_BYTE_BLOB* app=nullptr;
    DWORD result=FwpmGetAppIdFromFileName0(argv[4],&app);
    if(result||!app){std::wcout<<L"WFP007_APPID_UNKNOWN status="<<result<<std::endl;return result?result:ERROR_INVALID_DATA;}
    FWPM_NET_EVENT_ENUM_TEMPLATE0 t{};t.startTime=ft(start);t.endTime=ft(end);
    HANDLE e=nullptr;result=FwpmNetEventCreateEnumHandle0(h,&t,&e);
    UINT32 seen=0,peerEvents=0,drops=0,missing=0;
    if(!result){
        for(;;){
            UINT32 count=0;FWPM_NET_EVENT2** rows=nullptr;
            result=FwpmNetEventEnum2(h,e,256,&rows,&count);
            if(result)break;
            for(UINT32 i=0;i<count;i++){
                auto r=rows[i];if(!r)continue;const auto& a=r->header;
                const UINT32 needed=FWPM_NET_EVENT_FLAG_IP_VERSION_SET|FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET|
                    FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET|FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET;
                if((a.flags&needed)!=needed){missing++;continue;}
                if(a.ipVersion!=FWP_IP_VERSION_V4||a.ipProtocol!=6||a.remoteAddrV4!=peer||a.remotePort!=443)continue;
                ULONGLONG when=ftv(a.timeStamp);
                if(when<start||when>end)continue;
                peerEvents++;
                const wchar_t* appMatch=L"UNKNOWN";
                if((a.flags&FWPM_NET_EVENT_FLAG_APP_ID_SET)&&a.appId.size&&a.appId.data)
                    appMatch=(a.appId.size==app->size&&memcmp(a.appId.data,app->data,app->size)==0)?L"True":L"False";
                const wchar_t* loc=L"UNKNOWN";
                if(a.flags&FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET)loc=a.localAddrV4==source?L"A1":a.localAddrV4==0?L"UNASSIGNED":L"OTHER";
                std::wcout<<L"WFP007_EVENT ft="<<when<<L" app_match="<<appMatch<<L" source="<<loc<<L" peer=A2:443 port=";
                if(a.flags&FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET)std::wcout<<a.localPort;else std::wcout<<L"UNKNOWN";
                std::wcout<<L" type="<<r->type<<L" flags="<<a.flags;
                if(r->type==FWPM_NET_EVENT_TYPE_CLASSIFY_DROP&&r->classifyDrop){
                    auto d=r->classifyDrop;drops++;
                    std::wcout<<L" classify_drop=True filter="<<d->filterId<<L" layer_id="<<d->layerId
                        <<L" direction="<<d->msFwpDirection<<L" reauth_reason="<<d->reauthReason
                        <<L" reauth_flag="<<((a.flags&FWPM_NET_EVENT_FLAG_REAUTH_REASON_SET)?L"True":L"False");
                    std::wcout<<std::endl;
                    FWPM_FILTER0* f=nullptr;
                    DWORD status=FwpmFilterGetById0(h,d->filterId,&f);
                    if(!status&&f){printFilter(f,0);FwpmFreeMemory0((void**)&f);}
                    else std::wcout<<L"WFP004_NATIVE_LOOKUP_UNKNOWN id="<<d->filterId<<L" status="<<status<<std::endl;
                }else{std::wcout<<L" classify_drop=False"<<std::endl;}
            }
            seen+=count;if(rows)FwpmFreeMemory0((void**)&rows);
            if(!count||seen>=100000)break;
        }
        FwpmNetEventDestroyEnumHandle0(h,e);
    }
    FwpmFreeMemory0((void**)&app);
    std::wcout<<L"WFP007_ENUM status="<<result<<L" seen="<<seen<<L" peer_events="<<peerEvents<<L" peer_drops="<<drops
        <<L" missing_header="<<missing<<L" capped="<<(seen>=100000?L"True":L"False")<<L" losses=UNKNOWN"<<std::endl;
    return result;
}

int wmain(int argc,wchar_t**argv){
    if(argc!=3&&argc!=7)return 2;
    HANDLE h=nullptr;
    DWORD result=FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&h);
    if(result){std::wcout<<L"WFP004_NATIVE_ERROR engine="<<result<<std::endl;return 3;}
    if(wcscmp(argv[1],L"events")==0){result=events(h,argc,argv);}
    else if(argc!=3){result=ERROR_INVALID_PARAMETER;}
    else if(wcscmp(argv[1],L"id")==0){
        UINT64 id=_wcstoui64(argv[2],nullptr,10);FWPM_FILTER0* f=nullptr;
        result=FwpmFilterGetById0(h,id,&f);
        if(!result && f){printFilter(f,0);FwpmFreeMemory0((void**)&f);}
        else std::wcout<<L"WFP004_NATIVE_LOOKUP_UNKNOWN id="<<id<<L" status="<<result<<std::endl;
    }else if(wcscmp(argv[1],L"if")==0){
        NET_LUID luid{};auto index=(NET_IFINDEX)wcstoul(argv[2],nullptr,10);
        result=ConvertInterfaceIndexToLuid(index,&luid);
        if(!result){
            std::wcout<<L"WFP004_NATIVE_LUID if="<<index<<L" luid="<<luid.Value<<std::endl;
            HANDLE e=nullptr;result=FwpmFilterCreateEnumHandle0(h,nullptr,&e);
            unsigned matches=0,seen=0;
            if(!result){
                for(;;){
                    UINT32 n=0;FWPM_FILTER0** fs=nullptr;
                    result=FwpmFilterEnum0(h,e,256,&fs,&n);
                    if(result)break;
                    for(UINT32 i=0;i<n;i++){
                        auto f=fs[i];if(!f||!f->displayData.name)continue;
                        if(eq(f->layerKey,FWPM_LAYER_ALE_AUTH_CONNECT_V4)&&wcsncmp(f->displayData.name,L"Xray TUN:",9)==0){
                            printFilter(f,luid.Value);matches++;
                        }
                    }
                    seen+=n;if(fs)FwpmFreeMemory0((void**)&fs);
                    if(!n || seen>100000)break;
                }
                FwpmFilterDestroyEnumHandle0(h,e);
            }
            std::wcout<<L"WFP004_ENUM count="<<seen<<L" own_connect_filters="<<matches<<L" status="<<result<<std::endl;
        }
    }else result=ERROR_INVALID_PARAMETER;
    FwpmEngineClose0(h);return result?4:0;
}
