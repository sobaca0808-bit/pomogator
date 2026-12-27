// Read-only WFP filter inspection for isolated experiment 004.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <rpc.h>
#include <objbase.h>
#include <initguid.h>
#include <fwpmu.h>
#include <netioapi.h>
#include <iostream>
#include <string>
#include <cwchar>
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
int wmain(int argc,wchar_t**argv){
    if(argc!=3)return 2;
    HANDLE h=nullptr;
    DWORD result=FwpmEngineOpen0(nullptr,RPC_C_AUTHN_WINNT,nullptr,nullptr,&h);
    if(result){std::wcout<<L"WFP004_NATIVE_ERROR engine="<<result<<std::endl;return 3;}
    if(wcscmp(argv[1],L"id")==0){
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
