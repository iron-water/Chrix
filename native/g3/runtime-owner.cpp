// SPDX-License-Identifier: GPL-2.0-or-later
// Included in chrix-job.dll. One ordinary-user guardian per broker. No PID kills, disk
// receipts, prefix scans or recursive directory removal. Handles, not names, prove ownership.
static std::wstring id_text(const GUID &id){wchar_t b[40];check(StringFromGUID2(id,b,40)==39,"session GUID");return std::wstring(b+1,36);}
static std::wstring profile_name(const GUID &id){return L"Chrix.Local."+id_text(id);}
static fs::path stage_base_dir(){
    wchar_t env[2048];
    DWORD n=GetEnvironmentVariableW(L"CHRIX_STAGE_ROOT",env,2048);
    if(n>0&&n<2048){
        fs::path p(env,env+n);
        DWORD a=GetFileAttributesW(p.c_str());
        if(a!=INVALID_FILE_ATTRIBUTES&&(a&FILE_ATTRIBUTE_DIRECTORY)&&!(a&FILE_ATTRIBUTE_REPARSE_POINT))return p;
    }
    return fs::temp_directory_path();
}
static fs::path stage_path(const GUID &id){return stage_base_dir()/(L"chrix-worker-"+id_text(id));}
static void open_file(H &h,const fs::path &p,DWORD access,DWORD sharing,DWORD mode,DWORD flags){
    HANDLE f=CreateFileW(p.c_str(),access,sharing,nullptr,mode,flags,nullptr);check(f!=INVALID_HANDLE_VALUE,"open owned object");h.v=f;}
static void open_file_dacl(H &h,const fs::path &p,DWORD access,DWORD sharing,DWORD mode,DWORD flags,const std::wstring &owner,const std::wstring &reader){
    std::wstring spec=L"D:P(A;;FA;;;SY)(A;;FA;;;"+owner+L")";
    if(!reader.empty())spec+=L"(A;;FRFX;;;"+reader+L")";
    PSECURITY_DESCRIPTOR sd=nullptr;check(!!ConvertStringSecurityDescriptorToSecurityDescriptorW(spec.c_str(),SDDL_REVISION_1,&sd,nullptr),"stage file SDDL");
    SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};
    HANDLE f=CreateFileW(p.c_str(),access,sharing,&sa,mode,flags,nullptr);
    DWORD err=GetLastError();LocalFree(sd);SetLastError(err);
    check(f!=INVALID_HANDLE_VALUE,"create owned object");h.v=f;
}
static BY_HANDLE_FILE_INFORMATION identity(HANDLE file,bool dir){BY_HANDLE_FILE_INFORMATION i{};
    check(!!GetFileInformationByHandle(file,&i)&&!(i.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)&&
          !!(i.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)==dir&&(dir||i.nNumberOfLinks==1),"unexpected object or link");return i;}
static bool same(const BY_HANDLE_FILE_INFORMATION &a,const BY_HANDLE_FILE_INFORMATION &b){return a.dwVolumeSerialNumber==b.dwVolumeSerialNumber&&
    a.nFileIndexHigh==b.nFileIndexHigh&&a.nFileIndexLow==b.nFileIndexLow&&!CompareFileTime(&a.ftCreationTime,&b.ftCreationTime);}
static bool retiring(DWORD error,ULONGLONG deadline){return GetTickCount64()<deadline&&
    (error==ERROR_ACCESS_DENIED||error==ERROR_SHARING_VIOLATION||error==ERROR_LOCK_VIOLATION||error==ERROR_USER_MAPPED_FILE);}
static void unlink_handle(H &h,ULONGLONG deadline){FILE_DISPOSITION_INFO info{TRUE};
    while(!SetFileInformationByHandle(h.v,FileDispositionInfo,&info,sizeof(info))){auto e=GetLastError();
        if(!retiring(e,deadline)){SetLastError(e);check(false,"remove owned object");}Sleep(40);}
    h.close();}
struct OwnedStage {
    struct File{fs::path name;BY_HANDLE_FILE_INFORMATION id{};H pin;bool removed=false;};
    GUID id{};std::wstring owner,reader,name;fs::path path;PSID sid=nullptr;bool ownsProfile=false,createdStage=false;
    H stage,profileDir;std::vector<std::unique_ptr<File>> files;std::vector<std::unique_ptr<H>> externalPins;PSID acSid=nullptr;
    ~OwnedStage(){if(acSid)LocalFree(acSid);if(sid)FreeSid(sid);} // no blind destructor retry or sweeping of an old path
    bool has_ac_rx_fast(const fs::path &p){
        PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;std::wstring s=p.wstring();
        if(GetNamedSecurityInfoW(s.data(),SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,&dacl,nullptr,&sd)!=ERROR_SUCCESS)return false;
        bool ok=false;
        if(dacl&&acSid){
            ACL_SIZE_INFORMATION info{};
            if(GetAclInformation(dacl,&info,sizeof(info),AclSizeInformation)){
                const DWORD need=FILE_GENERIC_READ|FILE_GENERIC_EXECUTE;
                for(DWORD i=0;i<info.AceCount;i++){PACE_HEADER hdr=nullptr;
                    if(GetAce(dacl,i,(LPVOID*)&hdr)&&hdr->AceType==ACCESS_ALLOWED_ACE_TYPE){
                        auto *ace=(ACCESS_ALLOWED_ACE*)hdr;
                        if(EqualSid(&ace->SidStart,acSid)&&((ace->Mask&need)==need)){ok=true;break;}
                    }
                }
            }
        }
        if(sd)LocalFree(sd);return ok;
    }
    void grant_ac_rx(const fs::path &p,bool dir){
        (void)&acl;
        if(has_ac_rx_fast(p))return;
        PACL oldDacl=nullptr,newDacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;std::wstring s=p.wstring();
        if(GetNamedSecurityInfoW(s.data(),SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,&oldDacl,nullptr,&sd)!=ERROR_SUCCESS)return;
        EXPLICIT_ACCESSW ea{};
        ea.grfAccessPermissions=FILE_GENERIC_READ|FILE_GENERIC_EXECUTE;
        ea.grfAccessMode=GRANT_ACCESS;
        ea.grfInheritance=dir?(CONTAINER_INHERIT_ACE|OBJECT_INHERIT_ACE):NO_INHERITANCE;
        ea.Trustee.TrusteeForm=TRUSTEE_IS_SID;
        ea.Trustee.ptstrName=(LPWSTR)acSid;
        if(SetEntriesInAclW(1,&ea,oldDacl,&newDacl)==ERROR_SUCCESS){
            SetNamedSecurityInfoW(s.data(),SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,newDacl,nullptr);
            if(newDacl)LocalFree(newDacl);
        }
        if(sd)LocalFree(sd);
    }
    static bool has_ac_rx(const fs::path &p){
        PACL dacl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;std::wstring s=p.wstring();
        if(GetNamedSecurityInfoW(s.data(),SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,&dacl,nullptr,&sd)!=ERROR_SUCCESS)return false;
        bool ok=false;PSID acSid=nullptr;
        if(dacl&&ConvertStringSidToSidW(L"S-1-15-2-1",&acSid)){
            ACL_SIZE_INFORMATION info{};
            if(GetAclInformation(dacl,&info,sizeof(info),AclSizeInformation)){
                const DWORD need=FILE_GENERIC_READ|FILE_GENERIC_EXECUTE;
                for(DWORD i=0;i<info.AceCount;i++){
                    PACE_HEADER hdr=nullptr;
                    if(GetAce(dacl,i,(LPVOID*)&hdr)&&hdr->AceType==ACCESS_ALLOWED_ACE_TYPE){
                        auto *ace=(ACCESS_ALLOWED_ACE*)hdr;
                        if(EqualSid(&ace->SidStart,acSid)&&((ace->Mask&need)==need)){ok=true;break;}
                    }
                }
            }
            LocalFree(acSid);
        }
        if(sd)LocalFree(sd);return ok;
    }
    void write_text(const wchar_t *leaf,const std::string &content){
        H out;auto entry=std::make_unique<File>();entry->name=path/leaf;
        open_file_dacl(out,entry->name,GENERIC_WRITE|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,owner,reader);
        entry->id=identity(out.v,false);files.push_back(std::move(entry));auto &f=*files.back();
        DWORD w=0;check(!!WriteFile(out.v,content.data(),(DWORD)content.size(),&w,nullptr)&&w==content.size(),"write stage text");
        out.close();open_file(f.pin,f.name,GENERIC_READ,FILE_SHARE_READ,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT);
        check(same(f.id,identity(f.pin.v,false)),"stage text changed");
    }
    void stage_readonly_ref(const fs::path &src,const wchar_t *pathLeaf,const wchar_t *copyLeaf){
        // Zero-copy read-execute sharing for immutable large runtime files (chrix-aot.dll,
        // chrix-kernel.dll, optional initrd): pins a non-reparse FILE_SHARE_READ handle for the
        // session lifetime while keeping AppContainer strictly FRFX-only. Falls back to copy if ACL fails.
        {H probe;open_file(probe,src,GENERIC_READ|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT);
         identity(probe.v,false);}
        grant_ac_rx(src,false);
        if(has_ac_rx_fast(src)){
            auto pin=std::make_unique<H>();
            open_file(*pin,src,GENERIC_READ|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT);
            identity(pin->v,false);
            wchar_t fbuf[4096];DWORD fn=GetFinalPathNameByHandleW(pin->v,fbuf,4096,FILE_NAME_NORMALIZED);
            std::wstring ws=(fn>0&&fn<4096)?std::wstring(fbuf,fn):fs::canonical(src).wstring();
            int need=WideCharToMultiByte(CP_UTF8,0,ws.data(),(int)ws.size(),nullptr,0,nullptr,nullptr);
            if(need>0){std::string utf8((size_t)need,'\0');
                if(WideCharToMultiByte(CP_UTF8,0,ws.data(),(int)ws.size(),utf8.data(),need,nullptr,nullptr)==need){
                    externalPins.push_back(std::move(pin));
                    write_text(pathLeaf,utf8);return;}}
        }
        copy(src,copyLeaf);
    }
    void copy(const fs::path &src,const wchar_t *leaf){
        H in,out;open_file(in,src,GENERIC_READ,FILE_SHARE_READ,OPEN_EXISTING,FILE_FLAG_SEQUENTIAL_SCAN);
        auto entry=std::make_unique<File>();entry->name=path/leaf;
        open_file_dacl(out,entry->name,GENERIC_WRITE|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,owner,reader);
        entry->id=identity(out.v,false);files.push_back(std::move(entry));auto &f=*files.back();
        std::vector<BYTE> b(262144);DWORD n,w;for(;;){check(!!ReadFile(in.v,b.data(),(DWORD)b.size(),&n,nullptr),"read stage input");if(!n)break;
            check(!!WriteFile(out.v,b.data(),n,&w,nullptr)&&w==n,"copy stage file");}
        out.close();open_file(f.pin,f.name,GENERIC_READ,FILE_SHARE_READ,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT);
        check(same(f.id,identity(f.pin.v,false)),"stage file changed");
    }
    struct PinItem{std::unique_ptr<H> pin;std::string utf8;const wchar_t *leaf=nullptr;fs::path fallbackSrc;const wchar_t *fallbackCopy=nullptr;};
    void prepare_pin(const fs::path &src,const wchar_t *pathLeaf,const wchar_t *copyLeaf,PinItem &out){
        out.leaf=pathLeaf;out.fallbackSrc=src;out.fallbackCopy=copyLeaf;
        grant_ac_rx(src,false);
        auto pin=std::make_unique<H>();
        open_file(*pin,src,GENERIC_READ|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT);
        identity(pin->v,false);
        if(has_ac_rx_fast(src)){
            wchar_t fbuf[4096];DWORD fn=GetFinalPathNameByHandleW(pin->v,fbuf,4096,FILE_NAME_NORMALIZED);
            std::wstring ws=(fn>0&&fn<4096)?std::wstring(fbuf,fn):fs::canonical(src).wstring();
            int need=WideCharToMultiByte(CP_UTF8,0,ws.data(),(int)ws.size(),nullptr,0,nullptr,nullptr);
            if(need>0){
                std::string utf8((size_t)need,'\0');
                if(WideCharToMultiByte(CP_UTF8,0,ws.data(),(int)ws.size(),utf8.data(),need,nullptr,nullptr)==need){
                    out.pin=std::move(pin);out.utf8=std::move(utf8);return;
                }
            }
        }
    }
    struct BgPinArgs{
        OwnedStage *self;fs::path base;unsigned machine;const wchar_t *kOv;const wchar_t *aOv;unsigned flags;
        std::vector<PinItem> items;std::vector<std::unique_ptr<H>> extra;std::string err;
    };
    static DWORD WINAPI bg_pin_proc(LPVOID raw){
        auto *a=(BgPinArgs*)raw;
        try{
            a->self->grant_ac_rx(a->base,true);
            if(a->flags&8u){
                PinItem pw;a->self->prepare_pin(a->base/L"Chrix.Worker.exe",L"worker.path",L"Chrix.Worker.exe",pw);
                a->items.push_back(std::move(pw));
                auto pin_opt=[&](const wchar_t *fname,bool req){
                    std::error_code ec;fs::path fp=a->base/fname;
                    if(!req&&!fs::exists(fp,ec))return;
                    a->self->grant_ac_rx(fp,false);
                    auto hp=std::make_unique<H>();open_file(*hp,fp,GENERIC_READ|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT);
                    identity(hp->v,false);a->extra.push_back(std::move(hp));
                };
                pin_opt(L"chrix-device-shim.dll",true);
                if(!fs::exists(a->base/L"self-contained-v1")){
                    pin_opt(L"Chrix.Worker.dll",true);
                    pin_opt(L"Chrix.Worker.runtimeconfig.json",true);
                    pin_opt(L"Chrix.Worker.deps.json",false);
                    if(a->machine==183u)pin_opt(L"Chrix.Arm64.dll",false);
                }
            }
            fs::path ksrc=(a->kOv&&*a->kOv)?fs::path(a->kOv):(a->machine==62?a->base.parent_path()/L"x64":a->base)/L"chrix-kernel.dll";
            PinItem pk;a->self->prepare_pin(ksrc,L"kernel.path",L"chrix-kernel.dll",pk);
            a->items.push_back(std::move(pk));
            if(a->machine==62){
                fs::path aotPath=(a->aOv&&*a->aOv&&fs::exists(fs::path(a->aOv)))?fs::path(a->aOv):((a->base.parent_path()/L"x64")/L"chrix-aot.dll");
                if(fs::exists(aotPath)){
                    PinItem pa;a->self->prepare_pin(aotPath,L"aot.path",L"chrix-aot.dll",pa);
                    a->items.push_back(std::move(pa));
                }
            }
        }catch(const std::exception &e){a->err=e.what();}
        return 0;
    }
    void prepare(const fs::path &base,const fs::path &initrd,unsigned machine,const wchar_t *kernelOverride=nullptr,const wchar_t *aotOverride=nullptr,unsigned flags=0){
        check(SUCCEEDED(CoCreateGuid(&id)),"new session GUID");name=profile_name(id);path=stage_path(id);
        struct MetaPinArgs{OwnedStage *self;BgPinArgs bg;unsigned flags;std::string metaErr;};
        MetaPinArgs ma{this,{this,base,machine,kernelOverride,aotOverride,flags,{},{},{}},flags,{}};
        HANDLE bgTh=CreateThread(nullptr,0,[](LPVOID raw)->DWORD{
            auto *m=(MetaPinArgs*)raw;
            try{
                H token;check(!!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.v),"owner token");
                auto elev=info(token.v,TokenElevation),u=info(token.v,TokenUser);
                if(!(m->flags&1u))check(!((TOKEN_ELEVATION*)elev.data())->TokenIsElevated,"non-elevated owner required");
                m->self->owner=sidtext(((TOKEN_USER*)u.data())->User.Sid);
                ConvertStringSidToSidW(L"S-1-15-2-1",&m->self->acSid);
                bg_pin_proc(&m->bg);
            }catch(const std::exception &e){m->metaErr=e.what();}
            return 0;
        },&ma,0,nullptr);
        // Profile creation can fail on a host without AppContainer support.
        // The background pin thread borrows ma and this stage until joined.
        struct JoinPins {
            HANDLE thread;
            void join(){if(thread){WaitForSingleObject(thread,INFINITE);CloseHandle(thread);thread=nullptr;}}
            ~JoinPins(){join();}
        } pins{bgTh};

        check(SUCCEEDED(CreateAppContainerProfile(name.c_str(),L"Chrix ephemeral worker",name.c_str(),nullptr,0,&sid)),"new session profile");ownsProfile=true;reader=sidtext(sid);
        PWSTR folder=nullptr;check(SUCCEEDED(GetAppContainerFolderPath(reader.c_str(),&folder)),"profile folder");fs::path pf(folder);CoTaskMemFree(folder);
        open_file(profileDir,pf,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT);
        identity(profileDir.v,true);

        if(bgTh)pins.join();
        else{
            H token;check(!!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.v),"owner token");
            auto elev=info(token.v,TokenElevation),u=info(token.v,TokenUser);
            if(!(flags&1u))check(!((TOKEN_ELEVATION*)elev.data())->TokenIsElevated,"non-elevated owner required");
            owner=sidtext(((TOKEN_USER*)u.data())->User.Sid);ConvertStringSidToSidW(L"S-1-15-2-1",&acSid);bg_pin_proc(&ma.bg);
        }
        if(!ma.metaErr.empty())throw std::runtime_error(ma.metaErr);
        if(!ma.bg.err.empty())throw std::runtime_error(ma.bg.err);

        // Never expose a writable inherited DACL, even briefly, while acquiring the directory pin.
        auto dacl=L"D:P(A;;FA;;;SY)(A;;FA;;;"+owner+L")(A;;FRFX;;;"+reader+L")";
        PSECURITY_DESCRIPTOR sd=nullptr;check(!!ConvertStringSecurityDescriptorToSecurityDescriptorW(dacl.c_str(),SDDL_REVISION_1,&sd,nullptr),"stage DACL");
        SECURITY_ATTRIBUTES sa{sizeof(sa),sd,FALSE};BOOL created=CreateDirectoryW(path.c_str(),&sa);DWORD err=GetLastError();LocalFree(sd);SetLastError(err);check(!!created,"new session stage");createdStage=true;
        open_file(stage,path,DELETE|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE,OPEN_EXISTING,FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT);
        identity(stage.v,true);

        for(auto &ep:ma.bg.extra)externalPins.push_back(std::move(ep));
        if(!(flags&8u)){
            for(auto f:{L"Chrix.Worker.exe",L"chrix-device-shim.dll"})copy(base/f,f);
            if(!fs::exists(base/L"self-contained-v1")){
                for(auto f:{L"Chrix.Worker.dll",L"Chrix.Worker.runtimeconfig.json"})copy(base/f,f);
                if(fs::exists(base/L"Chrix.Worker.deps.json"))copy(base/L"Chrix.Worker.deps.json",L"Chrix.Worker.deps.json");
                if(machine==183u&&fs::exists(base/L"Chrix.Arm64.dll"))copy(base/L"Chrix.Arm64.dll",L"Chrix.Arm64.dll");
            }
        }
        for(auto &pi:ma.bg.items){
            if(pi.pin){externalPins.push_back(std::move(pi.pin));write_text(pi.leaf,pi.utf8);}
            else copy(pi.fallbackSrc,pi.fallbackCopy);
        }
        if(!(flags&4u)){
            if(flags&2u)stage_readonly_ref(initrd,L"initrd.path",L"boot.cpio");
            else copy(initrd,L"boot.cpio");
        }
    }
    bool retire(){bool ok=true;auto deadline=GetTickCount64()+10000; // a terminated PE mapping may still be winding down
        for(auto &p:externalPins)p->close();
        externalPins.clear();
        for(auto &f:files)if(!f->removed)try{f->pin.close();H h;
            for(;;){auto file=CreateFileW(f->name.c_str(),DELETE|FILE_READ_ATTRIBUTES,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
                if(file!=INVALID_HANDLE_VALUE){h.v=file;break;}auto e=GetLastError();if(!retiring(e,deadline)){SetLastError(e);check(false,"open retiring stage file");}Sleep(40);}
            check(same(f->id,identity(h.v,false)),"refusing replacement stage file");unlink_handle(h,deadline);f->removed=true;
        }catch(const std::exception &e){fprintf(stderr,"[owner] %s\n",e.what());ok=false;}
        if(createdStage&&ok)try{check(stage.v!=nullptr,"unproven stage retained");identity(stage.v,true);unlink_handle(stage,deadline);createdStage=false;}catch(const std::exception &e){fprintf(stderr,"[owner] %s\n",e.what());ok=false;} // unknown children stay
        if(ownsProfile)try{check(profileDir.v!=nullptr,"unproven profile retained");identity(profileDir.v,true);profileDir.close();
            check(SUCCEEDED(DeleteAppContainerProfile(name.c_str())),"delete owned session profile");ownsProfile=false;
        }catch(const std::exception &e){fprintf(stderr,"[owner] %s\n",e.what());ok=false;}
        return ok;
    }
};
// Only the child creates/retains the kill-on-close job. The calling broker assigns ITSELF;
// neither side opens another PID to terminate it. A real synchronize handle survives PID reuse.
extern "C" __declspec(dllexport) uintptr_t chrix_join_owner(HANDLE guardian,uintptr_t remoteJob){
    H job;HANDLE wait=nullptr;
    if(!DuplicateHandle(guardian,(HANDLE)remoteJob,GetCurrentProcess(),&job.v,JOB_OBJECT_ASSIGN_PROCESS,FALSE,0)||
       !DuplicateHandle(GetCurrentProcess(),GetCurrentProcess(),guardian,&wait,SYNCHRONIZE|PROCESS_QUERY_INFORMATION,FALSE,0)||
       !AssignProcessToJobObject(job.v,GetCurrentProcess()))return 0;
    return (uintptr_t)wait;
}
// The resident pool owns many independent generations. Joining each new
// lifetime job would nest every subsequent guardian and keep old jobs alive
// until the daemon exits. Only the worker joins the slot's two jobs, at birth.
extern "C" __declspec(dllexport) uintptr_t chrix_watch_pool(HANDLE guardian){
    HANDLE wait=nullptr;
    if(!DuplicateHandle(GetCurrentProcess(),GetCurrentProcess(),guardian,&wait,
                        SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,0))return 0;
    return (uintptr_t)wait;
}
static DWORD active_count(HANDLE job){JOBOBJECT_BASIC_ACCOUNTING_INFORMATION i{};check(!!QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&i,sizeof(i),nullptr),"job population");return i.ActiveProcesses;}
static void reply(const char *s){printf("%s\n",s);fflush(stdout);}
static bool wants_retirement(HANDLE parent,bool pool){
    // Never let a stray duplicate of stdin keep the real broker's resources alive. The
    // process object, not pipe EOF/PID reuse, is the death signal. Only "retire" is graceful.
    auto pipe=GetStdHandle(STD_INPUT_HANDLE);char line[12]{};DWORD used=0;
    // Pool retirement runs in the background. Avoid waking every 2 ms per
    // idle standby, while process death still signals the wait immediately.
    for(;;){auto w=WaitForSingleObject(parent,pool?100:2);if(w==WAIT_OBJECT_0)return false;check(w==WAIT_TIMEOUT,"owner wait");
        DWORD n=0;if(!PeekNamedPipe(pipe,nullptr,0,nullptr,&n,nullptr))return false;if(!n)continue;
        DWORD got=0;if(!ReadFile(pipe,line+used,(std::min)(n,(DWORD)sizeof(line)-1-used),&got,nullptr)||!got)return false;used+=got;
        if(strchr(line,'\n'))return strcmp(line,"retire\r\n")==0||strcmp(line,"retire\n")==0;
        if(used==sizeof(line)-1)return false;}
}
extern "C" __declspec(dllexport) int chrix_runtime_owner_ex2(const wchar_t *runtime,const wchar_t *initrd,unsigned machine,const wchar_t *kernelOverride,const wchar_t *aotOverride,unsigned flags){
    // Flag 4 alone also appears in the native cold section path (flags=12).
    const bool pool=(flags&16u)!=0;
    if(pool&&((flags&~1u)!=(4u|16u)||machine!=62u))return 2;
    try{if(machine!=183&&machine!=62)return 2;H job,parent;job.v=CreateJobObjectW(nullptr,nullptr);check(job.v!=nullptr,"new lifetime job");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim{};lim.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        check(!!SetInformationJobObject(job.v,JobObjectExtendedLimitInformation,&lim,sizeof(lim)),"broker tree job limit");reply(std::to_string((uintptr_t)job.v).c_str());
        OwnedStage state;bool cleaned=false;
        try{
            state.prepare(runtime,initrd,machine,kernelOverride,aotOverride,flags);
            char line[64];if(!fgets(line,sizeof(line),stdin))throw std::runtime_error("missing parent handle");
            char *end=nullptr;parent.v=(HANDLE)(uintptr_t)strtoull(line,&end,10);
            check(end&&*end=='\n'&&parent.v,"invalid owner process handle");
            if(pool)check(GetProcessId(parent.v)&&WaitForSingleObject(parent.v,0)==WAIT_TIMEOUT,"pool not running");
            else{BOOL member=FALSE;check(IsProcessInJob(parent.v,job.v,&member)&&member,"broker not in owner job");}
            printf("%ls\n",id_text(state.id).c_str());fflush(stdout);
            if(wants_retirement(parent.v,pool)){
                auto rdeadline=GetTickCount64()+500;
                const DWORD expected=pool?0u:1u;
                while(WaitForSingleObject(parent.v,0)==WAIT_TIMEOUT&&active_count(job.v)>expected&&GetTickCount64()<rdeadline)Sleep(5);
                check(WaitForSingleObject(parent.v,0)==WAIT_TIMEOUT&&active_count(job.v)==expected,"broker still owns live children");
                cleaned=state.retire();reply(cleaned?"retired":"refused");}
        }catch(const std::exception &e){fprintf(stderr,"[owner] %s\n",e.what());reply("refused");}
        // A pool slot can retire independently, even if the control writer
        // disappears. Its private job never contains the pool or another slot.
        // Ordinary brokers still use the process object as the death signal.
        if(!parent.v){state.retire();return 1;}
        if(!pool)check(WaitForSingleObject(parent.v,INFINITE)==WAIT_OBJECT_0,"broker wait");
        if(active_count(job.v)){check(!!TerminateJobObject(job.v,1),"retire broker descendants");auto deadline=GetTickCount64()+15000;
            while(active_count(job.v)){check(GetTickCount64()<deadline,"descendants did not exit");Sleep(25);}}
        return cleaned||state.retire()?0:1;
    }catch(const std::exception &e){fprintf(stderr,"[owner] %s\n",e.what());return 1;}
}
extern "C" __declspec(dllexport) int chrix_runtime_owner_ex(const wchar_t *runtime,const wchar_t *initrd,unsigned machine,const wchar_t *kernelOverride){
    return chrix_runtime_owner_ex2(runtime,initrd,machine,kernelOverride,nullptr,0u);
}
extern "C" __declspec(dllexport) int chrix_runtime_owner(const wchar_t *runtime,const wchar_t *initrd,unsigned machine){
    return chrix_runtime_owner_ex2(runtime,initrd,machine,nullptr,nullptr,0u);
}
