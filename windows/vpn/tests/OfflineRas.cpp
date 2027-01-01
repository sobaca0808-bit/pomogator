// Disposable Windows runner only. Never dial, never accept or save credentials.
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <ras.h>
#include <raserror.h>
#include <vector>
#include <string>
#include <cstdio>
#pragma comment(lib, "rasapi32.lib")
int wmain(int argc, wchar_t** argv) {
    if ((argc!=2 && argc!=3) || !GetEnvironmentVariableW(L"GITHUB_ACTIONS",nullptr,0)) return 1;
    std::wstring name=argv[1];
    if (name.size()!=42 || (name.substr(0,10)!=L"PMT-PPPoE-" && name.substr(0,10)!=L"PMT-\u041F\u041F\u041F\u043E\u0415-") ||
        name.find_first_not_of(L"0123456789abcdef",10)!=std::wstring::npos) return 2;
    if(argc==3) {
        if(wcscmp(argv[2],L"--cleanup")) return 8;
        DWORD code=RasDeleteEntryW(nullptr,argv[1]);
        printf("RAS broadband cleanup code %lu\n",code);
        if(code!=0) return 9;
        return RasValidateEntryNameW(nullptr,argv[1])==0 ? 0 : 10;
    }
    if(RasValidateEntryNameW(nullptr,argv[1])!=0) return 3;
    DWORD size=sizeof(RASENTRYW);
    RASENTRYW e={}; e.dwSize=size;
    DWORD r=RasGetEntryPropertiesW(nullptr,L"",&e,&size,nullptr,nullptr);
    if(r) {printf("RAS defaults error %lu\n",r);return 4;}
    DWORD bytes=0,count=0;
    RasEnumDevicesW(nullptr,&bytes,&count);
    std::vector<RASDEVINFOW> devices(bytes/sizeof(RASDEVINFOW)+1);
    devices[0].dwSize=sizeof(RASDEVINFOW);
    if(RasEnumDevicesW(devices.data(),&bytes,&count))return 5;
    for(DWORD i=0;i<count;i++)if(!_wcsicmp(devices[i].szDeviceType,RASDT_PPPoE)){
        e.dwType=RASET_Broadband;
        e.dwFramingProtocol=RASFP_Ppp;
        e.dwfNetProtocols=RASNP_Ip;
        e.dwfOptions&=~RASEO_UseCountryAndAreaCodes;
        wcscpy_s(e.szDeviceName,devices[i].szDeviceName);
        wcscpy_s(e.szDeviceType,RASDT_PPPoE);
        wcscpy_s(e.szLocalPhoneNumber,L"PMT-OFFLINE");
        r=RasSetEntryPropertiesW(nullptr,argv[1],&e,sizeof(e),nullptr,0);
        printf("RAS broadband create code %lu\n",r);
        return r==0 ? 0:6;
    }
    puts("No PPPoE miniport in runner");
    return 7;
}
