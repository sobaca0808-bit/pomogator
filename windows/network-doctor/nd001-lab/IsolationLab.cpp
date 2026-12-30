// ND-001 A07: independent native Windows isolation fixture, NOT Network Doctor.
// Fixed self-modes only. No shell, network, registry writes, or arbitrary programs.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <stdexcept>
#include <vector>
#include <utility>
#include <cstdint>
#include <cstddef>
#include <cstring>

struct H {
    HANDLE h=nullptr;
    H()=default; explicit H(HANDLE v):h(v){}
    H(const H&)=delete; H& operator=(const H&)=delete;
    H(H&& x) noexcept:h(std::exchange(x.h,nullptr)){}
    H& operator=(H&& x) noexcept { if(this!=&x){reset();h=std::exchange(x.h,nullptr);}return *this; }
    ~H(){reset();}
    void reset(){if(h && h!=INVALID_HANDLE_VALUE){CloseHandle(h);}h=nullptr;}
    explicit operator bool() const{return h&&h!=INVALID_HANDLE_VALUE;}
};
[[noreturn]] static void fail(const char* label){const auto e=GetLastError();throw std::runtime_error(std::string(label)+" win32="+std::to_string(e));}
static void require(bool b,const char* label){if(!b)throw std::runtime_error(label);}
static std::wstring self(){std::vector<wchar_t> b(32768);DWORD n=GetModuleFileNameW(nullptr,b.data(),static_cast<DWORD>(b.size()));if(!n||n>=b.size())fail("GetModuleFileNameW");return {b.data(),n};}
static bool fixedMode(const std::wstring& m){return m==L"--fixture-normal"||m==L"--fixture-wait"||m==L"--fixture-tree"||m==L"--fixture-long"||m==L"--fixture-manager";}

// Heap storage is suitably aligned. Attribute values live until list deletion.
struct Attr {
    std::vector<std::max_align_t> data;
    LPPROC_THREAD_ATTRIBUTE_LIST p=nullptr;
    explicit Attr(DWORD count){SIZE_T bytes=0;InitializeProcThreadAttributeList(nullptr,count,0,&bytes);if(!bytes)fail("attribute size");data.resize((bytes+sizeof(std::max_align_t)-1)/sizeof(std::max_align_t));p=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(data.data());if(!InitializeProcThreadAttributeList(p,count,0,&bytes)){p=nullptr;fail("InitializeProcThreadAttributeList");}}
    Attr(const Attr&)=delete;Attr& operator=(const Attr&)=delete;
    ~Attr(){if(p)DeleteProcThreadAttributeList(p);}
    void set(DWORD_PTR k,void* v,SIZE_T n){if(!UpdateProcThreadAttribute(p,0,k,v,n,nullptr,nullptr))fail("UpdateProcThreadAttribute");}
};
struct Child {H process, thread; DWORD pid=0;};
struct Pipe {H read,write;Pipe(){SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};HANDLE r=nullptr,w=nullptr;if(!CreatePipe(&r,&w,&sa,0))fail("CreatePipe");read=H(r);write=H(w);if(!SetHandleInformation(read.h,HANDLE_FLAG_INHERIT,0))fail("read non-inherit");}};
static H nullInput(){SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};H h(CreateFileW(L"NUL",GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,&sa,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr));if(!h)fail("NUL input");return h;}
static H job(){
    H j(CreateJobObjectW(nullptr,nullptr));if(!j)fail("CreateJobObjectW");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li{};
    li.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    li.BasicLimitInformation.ActiveProcessLimit=8;
    if(!SetInformationJobObject(j.h,JobObjectExtendedLimitInformation,&li,sizeof(li)))fail("SetInformationJobObject");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION check{};
    if(!QueryInformationJobObject(j.h,JobObjectExtendedLimitInformation,&check,sizeof(check),nullptr))fail("Query extended limits");
    require((check.BasicLimitInformation.LimitFlags&JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)!=0,"kill-on-close not enabled");
    require((check.BasicLimitInformation.LimitFlags&(JOB_OBJECT_LIMIT_BREAKAWAY_OK|JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK))==0,"unexpected breakaway");
    return j;
}
static DWORD active(HANDLE j){JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a{};if(!QueryInformationJobObject(j,JobObjectBasicAccountingInformation,&a,sizeof(a),nullptr))fail("job accounting");return a.ActiveProcesses;}
static bool awaitEmpty(HANDLE j,DWORD ms){const auto end=GetTickCount64()+ms;do{if(active(j)==0)return true;Sleep(10);}while(GetTickCount64()<end);return active(j)==0;}
static bool exited(HANDLE p){const auto w=WaitForSingleObject(p,0);if(w==WAIT_OBJECT_0)return true;if(w==WAIT_TIMEOUT)return false;fail("wait process");}
static void killOwned(HANDLE j){if(!TerminateJobObject(j,0xdead))fail("TerminateJobObject");require(awaitEmpty(j,4000),"owned job not empty after termination");}

// Job-list association happens as part of CreateProcess, before any fixture code.
// No post-start assignment gap. No fallback to a non-job launch in the manager.
// The sole no-job path is a descendant that must inherit its parent's existing job.
static Child spawn(const std::wstring& mode,HANDLE j,HANDLE in,HANDLE out,bool suspended){
    require(fixedMode(mode),"not a fixed fixture mode");
    if(!j){BOOL inJob=FALSE;if(!IsProcessInJob(GetCurrentProcess(),nullptr,&inJob))fail("descendant job test");require(inJob!=FALSE,"descendant without inherited job denied");}
    DWORD flags=0;require(GetHandleInformation(in,&flags)&& (flags&HANDLE_FLAG_INHERIT),"stdin handle not inheritable");
    require(GetHandleInformation(out,&flags)&&(flags&HANDLE_FLAG_INHERIT),"stdout handle not inheritable");
    HANDLE handles[2]{in,out};HANDLE jobs[1]{j};
    Attr al(j?2:1);al.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST,handles,sizeof(handles));
    if(j)al.set(PROC_THREAD_ATTRIBUTE_JOB_LIST,jobs,sizeof(jobs));
    STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput=in;si.StartupInfo.hStdOutput=out;si.StartupInfo.hStdError=out;si.lpAttributeList=al.p;
    PROCESS_INFORMATION pi{};std::wstring path=self();require(path.find(L'"')==std::wstring::npos,"invalid own path");
    std::wstring line=L"\""+path+L"\" "+mode;
    std::vector<wchar_t> buf(line.begin(),line.end());buf.push_back(0);
    DWORD creation=EXTENDED_STARTUPINFO_PRESENT|CREATE_NO_WINDOW|(suspended?CREATE_SUSPENDED:0);
    if(!CreateProcessW(path.c_str(),buf.data(),nullptr,nullptr,TRUE,creation,nullptr,nullptr,&si.StartupInfo,&pi))fail("CreateProcessW (no fallback)");
    Child c;c.process=H(pi.hProcess);c.thread=H(pi.hThread);c.pid=pi.dwProcessId;
    if(j){BOOL member=FALSE;if(!IsProcessInJob(c.process.h,j,&member)||!member){
        // The returned process handle identifies our own creation, suspended before
        // any fixture instruction. Clean it even if the job check itself failed.
        if(!exited(c.process.h)){if(!TerminateProcess(c.process.h,0xbad))fail("terminate unverified own process");}
        require(WaitForSingleObject(c.process.h,4000)==WAIT_OBJECT_0,"unverified own process not confirmed stopped");
        killOwned(j);throw std::runtime_error("created process membership unconfirmed");}}
    return c;
}
static void resume(Child& c){if(ResumeThread(c.thread.h)==DWORD(-1))fail("ResumeThread");c.thread.reset();}
static void output(const char* s){const DWORD n=static_cast<DWORD>(strlen(s));DWORD done=0;if(!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),s,n,&done,nullptr)||done!=n)ExitProcess(3);}

static int fixture(const std::wstring& mode){
    if(mode==L"--fixture-normal"){output("FIXTURE_OK\n");return 0;}
    if(mode==L"--fixture-wait"){output("WAIT_READY\n");Sleep(30000);return 0;}
    if(mode==L"--fixture-long"){char data[4096];memset(data,'X',sizeof(data));for(int i=0;i<64;i++){DWORD n=0;if(!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),data,sizeof(data),&n,nullptr)||n!=sizeof(data))return 3;}return 0;}
    if(mode==L"--fixture-tree"){
        H input=nullInput();HANDLE stdOut=GetStdHandle(STD_OUTPUT_HANDLE);auto c=spawn(L"--fixture-wait",nullptr,input.h,stdOut,false);
        output("TREE_READY\n");return 0;
    }
    if(mode==L"--fixture-manager"){
        H inner=job();H input=nullInput();HANDLE stdOut=GetStdHandle(STD_OUTPUT_HANDLE);auto c=spawn(L"--fixture-wait",inner.h,input.h,stdOut,true);resume(c);
        output("MANAGER_READY\n");Sleep(30000);return 0;
    }
    return 2;
}

struct Capture {std::string data;bool eof=false,overflow=false;size_t bytes=0;};
static void drain(Pipe& p,Capture& c,size_t cap){
    if(c.eof||c.overflow)return;
    // Peek never consumes bytes; read at most available data into a fixed buffer.
    // Bounded per iteration so a fast producer cannot prevent deadline checks.
    for(int k=0;k<8;k++){
        DWORD avail=0;if(!PeekNamedPipe(p.read.h,nullptr,0,nullptr,&avail,nullptr)){if(GetLastError()==ERROR_BROKEN_PIPE){c.eof=true;return;}fail("PeekNamedPipe");}
        if(!avail)return;char chunk[4096];DWORD n=0;const DWORD ask=avail<sizeof(chunk)?avail:static_cast<DWORD>(sizeof(chunk));
        if(!ReadFile(p.read.h,chunk,ask,&n,nullptr)){if(GetLastError()==ERROR_BROKEN_PIPE){c.eof=true;return;}fail("ReadFile");}
        if(!n){c.eof=true;return;}c.bytes+=n;
        if(n>cap-c.data.size()){c.overflow=true;return;}c.data.append(chunk,n);
    }
}
struct Result {std::string status,detail;bool created=false,empty=false,marker=false,rootExited=false,treeObserved=false;DWORD code=STILL_ACTIVE;size_t stored=0;};
enum class Scenario {Normal,PreCancel,Cancel,Timeout,Tree,AfterCreateFailure,Overflow,Denied,CrashManager};
static Result run(Scenario s){
    Result r{};
    // No OS creation on cancelled/denied requests; the deny scenario is a deliberately
    // injected setup failure, NOT an assertion that the actual OS denied a job.
    if(s==Scenario::PreCancel||s==Scenario::Denied){r.status=s==Scenario::PreCancel?"CANCELLED":"DENIED";r.empty=true;return r;}
    H j=job();Pipe p;H in=nullInput();
    const std::wstring mode=s==Scenario::Normal?L"--fixture-normal":s==Scenario::Tree?L"--fixture-tree":s==Scenario::Overflow?L"--fixture-long":s==Scenario::CrashManager?L"--fixture-manager":L"--fixture-wait";
    Child child=spawn(mode,j.h,in.h,p.write.h,true);r.created=true;p.write.reset();in.reset();
    if(s==Scenario::AfterCreateFailure){killOwned(j.h);require(WaitForSingleObject(child.process.h,1000)==WAIT_OBJECT_0,"suspended process still present");Capture c;drain(p,c,16384);r.marker=!c.data.empty();r.stored=c.data.size();r.status="INJECTED_FAILURE";r.empty=active(j.h)==0;return r;}
    resume(child);Capture c;const auto started=GetTickCount64();const DWORD deadline=s==Scenario::Normal||s==Scenario::Overflow?6000:s==Scenario::CrashManager?7000:3000;
    bool crashed=false;
    try{
        while(true){
            drain(p,c,16384);r.stored=c.data.size();r.rootExited=exited(child.process.h);const DWORD count=active(j.h);
            if(count>=2||(s==Scenario::Tree&&r.rootExited&&count>=1))r.treeObserved=true;
            if(s==Scenario::CrashManager&&!crashed&&count>=2&&c.data.find("MANAGER_READY")!=std::string::npos){
                // Terminate only the manager handle returned by our own CreateProcess.
                // The outer job is not terminated; inner last-handle close must remove the leaf.
                if(!TerminateProcess(child.process.h,0xbeef))fail("terminate owned manager");crashed=true;
            }
            if(c.overflow){r.status="LIMIT";killOwned(j.h);break;}
            if(s==Scenario::Cancel&&c.data.find("WAIT_READY")!=std::string::npos){r.status="CANCELLED";killOwned(j.h);break;}
            if(r.rootExited&&count==0&&c.eof){if(!GetExitCodeProcess(child.process.h,&r.code))fail("exit code");r.status=crashed?"CRASH_CLEANED":r.code==0?"EXIT_OK":"EXIT_ERROR";break;}
            if(GetTickCount64()-started>=deadline){r.status="TIMEOUT";killOwned(j.h);break;}
            Sleep(10);
        }
        r.empty=active(j.h)==0;
        const char* marker=s==Scenario::Normal?"FIXTURE_OK":s==Scenario::Tree?"TREE_READY":s==Scenario::CrashManager?"MANAGER_READY":s==Scenario::Overflow?"NOT_A_FIXTURE_MARKER":"WAIT_READY";
        r.marker=c.data.find(marker)!=std::string::npos;
        return r;
    }catch(...){killOwned(j.h);throw;}
}
struct Test {const char* id;Scenario mode;const char* expected;bool created;bool marker;bool tree;};
static int tests(){
    // Separate owned sentinel job: never part of a tested job. After every test it
    // must still be active. It is cleaned separately at the end by its owner.
    H sentinelJob=job();Pipe pipe;H in=nullInput();auto sentinel=spawn(L"--fixture-wait",sentinelJob.h,in.h,pipe.write.h,true);pipe.write.reset();in.reset();resume(sentinel);
    const Test tests[]={
      {"ISO-T01",Scenario::Normal,"EXIT_OK",true,true,false},
      {"ISO-T02",Scenario::PreCancel,"CANCELLED",false,false,false},
      {"ISO-T03",Scenario::Cancel,"CANCELLED",true,true,false},
      {"ISO-T04",Scenario::Tree,"TIMEOUT",true,true,true},
      {"ISO-T05",Scenario::AfterCreateFailure,"INJECTED_FAILURE",true,false,false},
      {"ISO-T06",Scenario::Overflow,"LIMIT",true,false,false},
      {"ISO-T07",Scenario::CrashManager,"CRASH_CLEANED",true,true,true},
      {"ISO-T08",Scenario::Denied,"DENIED",false,false,false},
      {"ISO-T10",Scenario::Timeout,"TIMEOUT",true,true,false}
    };
    int pass=0;
    for(const auto& t:tests){
        try{auto r=run(t.mode);bool untouched=!exited(sentinel.process.h)&&active(sentinelJob.h)==1;
            bool ok=r.status==t.expected&&r.created==t.created&&r.empty&&r.marker==t.marker&&(!t.tree||r.treeObserved)&&r.stored<=16384&&untouched;
            if(t.mode==Scenario::Tree)ok=ok&&r.rootExited;
            if(t.mode==Scenario::CrashManager)ok=ok&&r.rootExited&&r.code==0xbeef;
            std::printf("%s %s status=%s created=%d empty=%d marker=%d tree=%d bytes=%zu sentinel_untouched=%d\n",t.id,ok?"PASS":"FAIL",r.status.c_str(),r.created,r.empty,r.marker,r.treeObserved,r.stored,untouched);std::fflush(stdout);if(ok)pass++;
        }catch(const std::exception& e){std::printf("%s FAIL %s\n",t.id,e.what());std::fflush(stdout);}
    }
    killOwned(sentinelJob.h);
    std::printf("SUMMARY %d/%zu passed; ISO-T09 module trust NOT RUN; ISO-T08 is injected setup-failure only\n",pass,sizeof(tests)/sizeof(tests[0]));
    return pass==static_cast<int>(sizeof(tests)/sizeof(tests[0]))?0:1;
}
int wmain(int argc,wchar_t** argv){
    try{
        if(argc==2&&fixedMode(argv[1]))return fixture(argv[1]);
        if(argc!=1){std::fprintf(stderr,"invalid arguments\n");return 2;}
        return tests();
    }catch(const std::exception& e){std::fprintf(stderr,"LAB_FAIL %s\n",e.what());return 1;}
}
