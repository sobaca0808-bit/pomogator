// ND-001 A05 native SDK compile-only check. No executable, no Windows API calls.
// Native SDK expected offsets. RAS offsets below test the independent pack-4
// hypothesis after SDK rejected the planned default managed x64 layout.
// Managed Marshal.SizeOf/OffsetOf must still be confirmed before A05 PASS.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <windows.h>
#include <ws2spi.h>
#include <ras.h>
#include <fwpmu.h>
#include <ifdef.h>
#include <cstddef>
#include <type_traits>

#define SAME(expr, val) static_assert((expr)==(val), #expr " differs from planned managed value " #val)
#define OFFSET(T,f,val) SAME(offsetof(T,f), val)
SAME(sizeof(void*),8);
SAME(sizeof(WCHAR),2);
SAME(sizeof(GUID),16);
SAME(sizeof(DWORD),4);
SAME(sizeof(int),4);
SAME(sizeof(LUID),8);
OFFSET(LUID,LowPart,0);
OFFSET(LUID,HighPart,4);
SAME(sizeof(NET_LUID),8);
OFFSET(NET_LUID,Value,0);

SAME(sizeof(WSAPROTOCOL_INFOW),628);
OFFSET(WSAPROTOCOL_INFOW,dwServiceFlags1,0);
OFFSET(WSAPROTOCOL_INFOW,dwServiceFlags2,4);
OFFSET(WSAPROTOCOL_INFOW,dwServiceFlags3,8);
OFFSET(WSAPROTOCOL_INFOW,dwServiceFlags4,12);
OFFSET(WSAPROTOCOL_INFOW,dwProviderFlags,16);
OFFSET(WSAPROTOCOL_INFOW,ProviderId,20);
OFFSET(WSAPROTOCOL_INFOW,dwCatalogEntryId,36);
OFFSET(WSAPROTOCOL_INFOW,ProtocolChain,40);
SAME(sizeof(WSAPROTOCOLCHAIN),32);
OFFSET(WSAPROTOCOLCHAIN,ChainLen,0);
OFFSET(WSAPROTOCOLCHAIN,ChainEntries,4);
SAME(sizeof(WSAPROTOCOLCHAIN::ChainEntries)/sizeof(DWORD),7);
OFFSET(WSAPROTOCOL_INFOW,iVersion,72);
OFFSET(WSAPROTOCOL_INFOW,iAddressFamily,76);
OFFSET(WSAPROTOCOL_INFOW,iMaxSockAddr,80);
OFFSET(WSAPROTOCOL_INFOW,iMinSockAddr,84);
OFFSET(WSAPROTOCOL_INFOW,iSocketType,88);
OFFSET(WSAPROTOCOL_INFOW,iProtocol,92);
OFFSET(WSAPROTOCOL_INFOW,iProtocolMaxOffset,96);
OFFSET(WSAPROTOCOL_INFOW,iNetworkByteOrder,100);
OFFSET(WSAPROTOCOL_INFOW,iSecurityScheme,104);
OFFSET(WSAPROTOCOL_INFOW,dwMessageSize,108);
OFFSET(WSAPROTOCOL_INFOW,dwProviderReserved,112);
OFFSET(WSAPROTOCOL_INFOW,szProtocol,116);
SAME(sizeof(WSAPROTOCOL_INFOW::szProtocol)/sizeof(WCHAR),256);

// SDK run #2 rejected the default-layout calculation. Test pack-4 hypothesis.
SAME(sizeof(RASCONNW),1388);
OFFSET(RASCONNW,dwSize,0);
OFFSET(RASCONNW,hrasconn,4);
OFFSET(RASCONNW,szEntryName,12);
OFFSET(RASCONNW,szDeviceType,526);
OFFSET(RASCONNW,szDeviceName,560);
OFFSET(RASCONNW,szPhonebook,818);
OFFSET(RASCONNW,dwSubEntry,1340);
OFFSET(RASCONNW,guidEntry,1344);
OFFSET(RASCONNW,dwFlags,1360);
OFFSET(RASCONNW,luid,1364);
OFFSET(RASCONNW,guidCorrelationId,1372);
SAME(sizeof(((RASCONNW*)nullptr)->szEntryName)/sizeof(WCHAR),257);
SAME(sizeof(((RASCONNW*)nullptr)->szDeviceType)/sizeof(WCHAR),17);
SAME(sizeof(((RASCONNW*)nullptr)->szDeviceName)/sizeof(WCHAR),129);
SAME(sizeof(((RASCONNW*)nullptr)->szPhonebook)/sizeof(WCHAR),260);
OFFSET(FWPM_PROVIDER0,providerKey,0);
OFFSET(FWPM_PROVIDER0,displayData,16);
OFFSET(FWPM_DISPLAY_DATA0,name,0);
OFFSET(FWPM_DISPLAY_DATA0,description,8);
OFFSET(FWPM_PROVIDER0,flags,32);
// Doctor reads only the prefix. This is not a full provider struct declaration.
struct ProviderHeadProjection {GUID id;wchar_t* name;wchar_t* description;UINT32 flags;};
SAME(sizeof(ProviderHeadProjection),40);
OFFSET(ProviderHeadProjection,id,0);
OFFSET(ProviderHeadProjection,name,16);
OFFSET(ProviderHeadProjection,description,24);
OFFSET(ProviderHeadProjection,flags,32);
static_assert(sizeof(ProviderHeadProjection)<=sizeof(FWPM_PROVIDER0),"provider prefix exceeds native struct");
