// SPDX-License-Identifier: GPL-2.0-or-later
// Compiled after a small, frozen prefix of the G0 Windows handle/ACL helpers.
// Both ordinary and elevated brokers launch a non-elevated, zero-capability
// AppContainer worker. Cold launch and single-use standby activation share policy.
// ChrixLaunchOpts::flags bits:
//   0x01: allowElevatedBroker (also required for an elevated broker in user mode)
//   0x02: pass DOTNET_GCLargePages=1 to worker environment
//   0x04: broker enabled SeIncreaseBasePriorityPrivilege (checked against its token)
//   0x08: boost soft working set to keep large AOT DLL & guest RAM resident
//   0x10: standby mode (launch Chrix.Worker.exe --standby <machine> with activation pipes only)
//   0x20: elevated scheduling, including a hard working-set floor when memory permits
//   0x40: automatic affinity, only if enough physical performance cores are usable
//   bits 8..11: broker vCPU count (0 = legacy staged configuration)
#include <algorithm>
#include <cstddef>
#include <new>
#include <thread>
#include <bcrypt.h>
#include <winioctl.h>
struct ChrixLaunchOpts {
    unsigned size;
    unsigned flags;
    HANDLE ramSection;         // optional Broker-created SEC_LARGE_PAGES section handle
    unsigned long long affinityMask; // 0 = inherit, or detect P cores with flag 0x40
    unsigned priorityClass;    // 0 = normal, ABOVE_NORMAL_PRIORITY_CLASS, HIGH_PRIORITY_CLASS
    unsigned cpuRateCapPct;    // 0 = uncapped, 1..95 = Job hard CPU rate cap (%)
    unsigned ioPriority;       // 0 = default, 2 = normal, 3 = high
    unsigned memPriority;      // 0 = default, 1..5 (MEMORY_PRIORITY_*)
    HANDLE initrdSection;
    unsigned initrdSize;
    HANDLE netWakeEvent;       // optional Broker-owned RX doorbell Event (duplicated SYNCHRONIZE-only into Worker)
};
static_assert(sizeof(ChrixLaunchOpts)==64,"ChrixLaunchOpts ABI size");
/* Both guest ISAs use the same physical arena. Standby has no guest RAM. */
static constexpr unsigned CHRIX_RAM_MIN_MIB=48, CHRIX_RAM_MAX_MIB=8192, CHRIX_STANDBY_CAP_MIB=1536;
static inline unsigned chrix_ram_max_mib(unsigned machine){return machine==62u||machine==183u?CHRIX_RAM_MAX_MIB:0;}
static_assert(sizeof(SIZE_T)==8,"guest Job memory limit requires 64-bit byte counts");
/* Broker-side jitcache telemetry line (existing [broker]/[waits] stderr channel): records
 * the trusted vCPU count, expected tag and hit/discard/cold-compile reasons for this session. */
static void chrix_log_jitcache(const chrix_jc::PreparedCache &jc){
    if(jc.prepareReason==chrix_jc::JITC_R_NONE&&jc.buildTag==0)return;
    fprintf(stderr,"[jitcache] vcpus=%u aot=%016llx tag=%016llx prepare=%s commit=%s carried=%llu compiled=%llu compileRejected=%llu discarded=%llu\n",
        jc.vcpus,(unsigned long long)jc.aotTag,(unsigned long long)jc.buildTag,
        chrix_jc::jitc_reason_name(jc.prepareReason),chrix_jc::jitc_reason_name(jc.commitReason),
        (unsigned long long)jc.carried,(unsigned long long)jc.compiled,
        (unsigned long long)jc.compiledRejected,(unsigned long long)jc.discarded);
    fflush(stderr);
}
struct Session;
static void jc_bg_stop(Session *s);
struct Session {
    PSID sid=nullptr;H job,child;HDESK desk=nullptr;
    unsigned long long appliedAffinity=0;
    unsigned appliedPriority=0,workerElevated=0,workerPid=0;
    unsigned appliedIoPriority=0,workingSetBoosted=0;
    LONG standbyAvailable=0; // Pool-owned activation is single-use, including on failure.
    LONG coldDataAvailable=0; // Only a real cold launch can bind once through chrix_bind_data.
    unsigned machine=0; /* 62 = amd64, 183 = arm64; recorded by the trusted launch path */
    chrix_jc::PreparedCache jc{};
    chrix_jc::BackgroundState jcBg{};
    std::thread jcThread;
    HANDLE jcStopEv=nullptr;
    bool jcCommitted=false,jcReported=false;
    ~Session(){
        jc_bg_stop(this);
        job.close();
        if(child.v){
            DWORD wr=WaitForSingleObject(child.v,10000);
            if(!jcCommitted){
                jcCommitted=true;
                if(wr==WAIT_OBJECT_0) chrix_jc::commit_with_state(jc,jcBg);
                else chrix_jc::cleanup_handles(jc);
            }
        } else if(!jcCommitted){
            jcCommitted=true;
            chrix_jc::cleanup_handles(jc);
        }
        if(jcStopEv){CloseHandle(jcStopEv);jcStopEv=nullptr;}
        if(!jcReported){jcReported=true;chrix_log_jitcache(jc);}
        if(desk)CloseDesktop(desk);
        if(sid)FreeSid(sid);
    }
};
/* W3 background jitcache worker: a low-priority Broker thread consumes miss entries published
 * by the still-running Worker, compiles them via chrix-aot.dll and persists merged cache blobs.
 * Every shared-memory input is re-validated/re-hashed/recompiled by chrix_jc::background_pass;
 * the Broker only writes the regular cache file (W^X unchanged). The thread is stopped and
 * joined before the final drain in chrix_wait()/Session, so closability stays bounded: each
 * pass is entry-capped, background mutex waits are short and the stop event wakes it promptly. */
static void jc_bg_loop(Session *s){
    SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_BELOW_NORMAL);
    try{
        ULONGLONG firstPending=0;
        bool stalled=false;
        for(;;){
            if(s->jcBg.disabled)break;
            bool done=chrix_jc::background_publish_done(s->jc);
            uint32_t pending=chrix_jc::background_pending(s->jc,s->jcBg);
            DWORD waitMs=(done&&pending&&!stalled)?0u:100u;
            if(WaitForSingleObject(s->jcStopEv,waitMs)==WAIT_OBJECT_0)break;
            if(s->jcBg.disabled)break;
            done=chrix_jc::background_publish_done(s->jc);
            pending=chrix_jc::background_pending(s->jc,s->jcBg);
            if(!pending){
                firstPending=0;
                stalled=false;
                if(done)break; /* Worker published its completion bit and all published misses are persisted. */
                continue;
            }
            ULONGLONG now=GetTickCount64();
            if(!firstPending)firstPending=now;
            bool due=(done&&!stalled)||(now-firstPending)>=2000ULL||(!stalled&&pending>=2048u);
            if(!due)continue;
            bool progressed=chrix_jc::background_pass(s->jc,s->jcBg,4096u);
            if(progressed){firstPending=0;stalled=false;}
            else{firstPending=now;stalled=true;} /* back off one window (busy mutex or unpublished page) */
        }
    }catch(...){
        s->jcBg.disabled=true; /* error fallback: the final synchronous drain still runs. */
    }
}
static void jc_bg_start(Session *s){
    if(!s->jc.missView||s->jc.buildTag==0)return;
    s->jcStopEv=CreateEventW(nullptr,TRUE,FALSE,nullptr);
    if(!s->jcStopEv)return;
    try{s->jcThread=std::thread([s](){jc_bg_loop(s);});}
    catch(...){CloseHandle(s->jcStopEv);s->jcStopEv=nullptr;}
}
static void jc_bg_stop(Session *s){
    if(s->jcStopEv)SetEvent(s->jcStopEv);
    if(s->jcThread.joinable())s->jcThread.join();
}
typedef LONG (NTAPI *NtSetInfoProcFn)(HANDLE,ULONG,PVOID,ULONG);
// A pool may be spawning other workers concurrently. Enable existing scheduling
// rights only on this thread, after child token validation and before any resume.
// Do not replace an existing impersonation token or adjust the pool process token.
struct SchedulingPrivileges {
    H threadToken;
    bool active=false;
    explicit SchedulingPrivileges(bool requested){
        if(!requested||OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&threadToken.v)||GetLastError()!=ERROR_NO_TOKEN)return;
        if(!ImpersonateSelf(SecurityImpersonation))return;
        active=true;
        if(!OpenThreadToken(GetCurrentThread(),TOKEN_ADJUST_PRIVILEGES,TRUE,&threadToken.v))return;
        for(const wchar_t *name:{L"SeIncreaseBasePriorityPrivilege",L"SeIncreaseWorkingSetPrivilege"}){
            TOKEN_PRIVILEGES tp{};
            tp.PrivilegeCount=1;
            tp.Privileges[0].Attributes=SE_PRIVILEGE_ENABLED;
            if(LookupPrivilegeValueW(nullptr,name,&tp.Privileges[0].Luid))
                AdjustTokenPrivileges(threadToken.v,FALSE,&tp,0,nullptr,nullptr);
        }
    }
    ~SchedulingPrivileges(){
        if(active&&!RevertToSelf()){
            // Never leave scheduling rights enabled on a reused pool thread.
            if(threadToken.v)AdjustTokenPrivileges(threadToken.v,TRUE,nullptr,0,nullptr,nullptr);
            SetThreadToken(nullptr,nullptr);
        }
    }
};
static bool priority_privilege_enabled(HANDLE token){
    LUID id{};
    if(!LookupPrivilegeValueW(nullptr,L"SeIncreaseBasePriorityPrivilege",&id))return false;
    try{
        auto bytes=info(token,TokenPrivileges);
        const auto *privs=reinterpret_cast<const TOKEN_PRIVILEGES *>(bytes.data());
        for(DWORD i=0;i<privs->PrivilegeCount;++i){
            const auto &p=privs->Privileges[i];
            if(p.Luid.LowPart==id.LowPart&&p.Luid.HighPart==id.HighPart)return (p.Attributes&SE_PRIVILEGE_ENABLED)!=0;
        }
    }catch(...){ /* Optional scheduling must not block launch. */ }
    return false;
}
// A single affinity mask cannot express multiple processor groups. Count eligible
// physical cores after applying the broker and worker constraints, excluding SMT siblings.
static DWORD_PTR available_performance_cores(DWORD_PTR allowed,unsigned vcpus){
    if(!allowed||!vcpus||GetActiveProcessorGroupCount()!=1)return 0;
    DWORD bytes=0;
    GetLogicalProcessorInformationEx(RelationProcessorCore,nullptr,&bytes);
    if(!bytes)return 0;
    std::unique_ptr<BYTE[]> buf(new(std::nothrow) BYTE[bytes]);
    using Row=SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX;
    if(!buf||!GetLogicalProcessorInformationEx(RelationProcessorCore,reinterpret_cast<Row *>(buf.get()),&bytes))return 0;
    DWORD_PTR mask=0;
    unsigned count=0;
    BYTE slowest=255,fastest=0;
    for(DWORD off=0;off<bytes;){
        constexpr size_t minRow=offsetof(Row,Processor)+sizeof(PROCESSOR_RELATIONSHIP);
        if(bytes-off<minRow)return 0;
        const auto *row=reinterpret_cast<const Row *>(buf.get()+off);
        if(row->Size<minRow||row->Size>bytes-off||row->Relationship!=RelationProcessorCore)return 0;
        const auto &core=row->Processor;
        if(core.GroupCount!=1||core.GroupMask[0].Group!=0)return 0;
        const BYTE level=core.EfficiencyClass;
        slowest=(std::min)(slowest,level);
        if(level>fastest){fastest=level;count=0;mask=0;}
        DWORD_PTR bits=core.GroupMask[0].Mask&allowed;
        if(bits&&level==fastest){mask|=bits;++count;}
        off+=row->Size;
    }
    return fastest>slowest&&count>=vcpus?mask:0;
}
static void try_boost_working_set(HANDLE child,unsigned ramMiB,bool largePages,bool hard,Session *s){
    MEMORYSTATUSEX ms{};ms.dwLength=sizeof(ms);
    if(!GlobalMemoryStatusEx(&ms)||ms.ullAvailPhys<(512ULL<<20))return;
    // A large-page section has already consumed its resident budget outside the
    // working set. Reserve only the pageable arena and the AOT/runtime footprint.
    const SIZE_T arena=largePages?0:(SIZE_T)ramMiB<<20;
    const SIZE_T want=(std::min)(arena+(384ULL<<20),ms.ullAvailPhys/3ULL);
    if(want<(64ULL<<20))return;
    const SIZE_T maxWs=(std::min)(want+(512ULL<<20),ms.ullAvailPhys/2ULL);
    const SIZE_T remaining=arena+(768ULL<<20);
    const SIZE_T reserve=(std::max)(1ULL<<30,ms.ullTotalPhys/8ULL);
    if(hard&&ms.ullAvailPhys>=remaining+reserve&&ms.ullAvailPageFile>=remaining&&
       SetProcessWorkingSetSizeEx(child,want,maxWs,QUOTA_LIMITS_HARDWS_MIN_ENABLE|QUOTA_LIMITS_HARDWS_MAX_DISABLE)){
        s->workingSetBoosted=1;
        return;
    }
    // Keep the soft hint if headroom or privilege is insufficient for a hard floor.
    if(SetProcessWorkingSetSizeEx(child,want,maxWs,QUOTA_LIMITS_HARDWS_MIN_DISABLE|QUOTA_LIMITS_HARDWS_MAX_DISABLE))
        s->workingSetBoosted=1;
}
static void apply_worker_scheduling(HANDLE broker,HANDLE brokerToken,unsigned ramMiB,bool largePages,const ChrixLaunchOpts *opts,Session *s){
    if(!opts)return;
    HANDLE child=s->child.v;
    // Warm requests come from a pipe. Validate claims against the authenticated
    // broker token, even if the pool itself happens to be elevated.
    TOKEN_ELEVATION elevation{};DWORD got=0;
    const bool elevated=(opts->flags&1u)!=0&&GetTokenInformation(brokerToken,TokenElevation,&elevation,sizeof(elevation),&got)&&elevation.TokenIsElevated;
    const bool admin=elevated&&(opts->flags&0x20u)!=0;
    const bool allowHigh=elevated||((opts->flags&4u)!=0&&priority_privilege_enabled(brokerToken));
    SchedulingPrivileges privileges(admin||(allowHigh&&opts->priorityClass==HIGH_PRIORITY_CLASS));
    bool capped=false;
    // Hard anti-starvation Job CPU rate cap (keeps Windows desktop UI responsive under high priority).
    if(opts->cpuRateCapPct>=1u&&opts->cpuRateCapPct<=95u){
        JOBOBJECT_CPU_RATE_CONTROL_INFORMATION rc{};
        rc.ControlFlags=JOB_OBJECT_CPU_RATE_CONTROL_ENABLE|JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
        rc.CpuRate=opts->cpuRateCapPct*100u;
        capped=!!SetInformationJobObject(s->job.v,JobObjectCpuRateControlInformation,&rc,sizeof(rc));
    }
    const bool autoAffinity=(opts->flags&0x40u)!=0;
    if(opts->affinityMask||autoAffinity){
        DWORD_PTR brokerMask=0,childMask=0,sysMask=0;
        if(GetProcessAffinityMask(broker,&brokerMask,&sysMask)&&GetProcessAffinityMask(child,&childMask,&sysMask)){
            DWORD_PTR safe=brokerMask&childMask;
            if(opts->affinityMask)safe&=opts->affinityMask;
            if(autoAffinity)safe=available_performance_cores(safe,(opts->flags>>8)&15u);
            if(safe)SetProcessAffinityMask(child,safe);
        }
    }
    const bool boundedHigh=allowHigh&&capped&&opts->cpuRateCapPct<=90u;
    if(opts->priorityClass!=0){
        DWORD want=NORMAL_PRIORITY_CLASS;
        if(opts->priorityClass==ABOVE_NORMAL_PRIORITY_CLASS)want=ABOVE_NORMAL_PRIORITY_CLASS;
        else if(opts->priorityClass==HIGH_PRIORITY_CLASS)
            want=boundedHigh?HIGH_PRIORITY_CLASS:ABOVE_NORMAL_PRIORITY_CLASS;
        if(!SetPriorityClass(child,want)&&want==HIGH_PRIORITY_CLASS)SetPriorityClass(child,ABOVE_NORMAL_PRIORITY_CLASS);
    }
    s->appliedPriority=GetPriorityClass(child);
    DWORD_PTR pm=0,sm=0;if(GetProcessAffinityMask(child,&pm,&sm))s->appliedAffinity=(unsigned long long)pm;
    // Leave execution-speed policy at the system default for ordinary user-mode launches.
    if(admin||s->appliedPriority==HIGH_PRIORITY_CLASS){
        PROCESS_POWER_THROTTLING_STATE pts{};
        pts.Version=PROCESS_POWER_THROTTLING_CURRENT_VERSION;
        pts.ControlMask=PROCESS_POWER_THROTTLING_EXECUTION_SPEED;
        pts.StateMask=0;
        SetProcessInformation(child,ProcessPowerThrottling,&pts,sizeof(pts));
    }
    if(opts->memPriority>=MEMORY_PRIORITY_VERY_LOW&&opts->memPriority<=MEMORY_PRIORITY_NORMAL){
        MEMORY_PRIORITY_INFORMATION mpi{};mpi.MemoryPriority=opts->memPriority;
        SetProcessInformation(child,ProcessMemoryPriority,&mpi,sizeof(mpi));
    }
    if(opts->ioPriority>=1u&&opts->ioPriority<=3u&&allowHigh&&(opts->ioPriority<3u||boundedHigh)){
        HMODULE nt=GetModuleHandleW(L"ntdll.dll");
        if(nt){
            auto fn=(NtSetInfoProcFn)GetProcAddress(nt,"NtSetInformationProcess");
            if(fn){
                ULONG iop=opts->ioPriority;
                if(fn(child,0x21u /* ProcessIoPriority */,&iop,sizeof(iop))>=0)s->appliedIoPriority=opts->ioPriority;
            }
        }
    }
    if(admin||(opts->flags&8u)!=0||largePages)try_boost_working_set(child,ramMiB,largePages,admin,s);
}
/* Sparse-aware FIPS SHA-256 via Windows CNG (BCryptHashData): skips unallocated sparse
 * holes without ReadFile syscalls by feeding a static 1 MiB zero buffer directly into CNG's
 * hand-tuned hardware SHA-NI implementation (~1.9 GB/s on Arrow Lake, zero custom crypto). */
namespace chrix_sha256 {

static inline const uint8_t *zero_1mib() {
    static const std::vector<uint8_t> zeros(1u << 20, 0);
    return zeros.data();
}

struct Hasher {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;

    ~Hasher() {
        if (hash) BCryptDestroyHash(hash);
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    }
    bool init() {
        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return false;
        return BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) >= 0;
    }
    bool update(const uint8_t *p, size_t n) {
        while (n) {
            ULONG step = static_cast<ULONG>((std::min<size_t>)(n, 1u << 28));
            if (BCryptHashData(hash, const_cast<PUCHAR>(p), step, 0) < 0) return false;
            p += step; n -= step;
        }
        return true;
    }
    bool update_zeros(uint64_t n) {
        const uint8_t *z = zero_1mib();
        while (n) {
            ULONG step = static_cast<ULONG>((std::min<uint64_t>)(n, 1ULL << 20));
            if (BCryptHashData(hash, const_cast<PUCHAR>(z), step, 0) < 0) return false;
            n -= step;
        }
        return true;
    }
    bool finish(uint8_t out32[32]) {
        return BCryptFinishHash(hash, out32, 32u, 0) >= 0;
    }
};

static inline bool query_allocated_ranges(HANDLE file, uint64_t len, std::vector<FILE_ALLOCATED_RANGE_BUFFER> &out) {
    out.clear();
    if (len < (1ULL << 20)) return false;
    BY_HANDLE_FILE_INFORMATION fi{};
    if (!GetFileInformationByHandle(file, &fi) || !(fi.dwFileAttributes & FILE_ATTRIBUTE_SPARSE_FILE)) return false;
    FILE_ALLOCATED_RANGE_BUFFER ranges[256];
    uint64_t pos = 0;
    while (pos < len) {
        FILE_ALLOCATED_RANGE_BUFFER q{};
        q.FileOffset.QuadPart = static_cast<LONGLONG>(pos);
        q.Length.QuadPart = static_cast<LONGLONG>(len - pos);
        DWORD got = 0;
        BOOL ok = DeviceIoControl(file, FSCTL_QUERY_ALLOCATED_RANGES, &q, sizeof(q), ranges, sizeof(ranges), &got, nullptr);
        DWORD err = ok ? ERROR_SUCCESS : GetLastError();
        if (!ok && err != ERROR_MORE_DATA) return false;
        DWORD cnt = got / sizeof(FILE_ALLOCATED_RANGE_BUFFER);
        if (!cnt) break;
        for (DWORD i = 0; i < cnt; ++i) {
            if (ranges[i].FileOffset.QuadPart < static_cast<LONGLONG>(pos) || ranges[i].Length.QuadPart <= 0) return false;
            uint64_t off = static_cast<uint64_t>(ranges[i].FileOffset.QuadPart);
            uint64_t rlen = static_cast<uint64_t>(ranges[i].Length.QuadPart);
            if (off > len - rlen) return false;
            out.push_back(ranges[i]);
            pos = off + rlen;
        }
        if (ok) break;
    }
    return true;
}

static inline bool read_exact(HANDLE file, uint8_t *dst, size_t n) {
    size_t done = 0;
    while (done < n) {
        DWORD got = 0;
        DWORD want = static_cast<DWORD>((std::min<size_t>)(n - done, 1u << 24));
        if (!ReadFile(file, dst + done, want, &got, nullptr) || got == 0) return false;
        done += got;
    }
    return true;
}

static inline bool has_nonzero(const uint8_t *p, size_t n) {
    const uint64_t *q = reinterpret_cast<const uint64_t *>(p);
    size_t qn = n >> 3;
    for (size_t k = 0; k < qn; ++k) if (q[k] != 0ULL) return true;
    for (size_t k = qn << 3; k < n; ++k) if (p[k] != 0) return true;
    return false;
}

} // namespace chrix_sha256

extern "C" __declspec(dllexport) int chrix_sha256_sparse_handle(HANDLE file, uint64_t length, uint8_t *outSha32) {
    if (!file || file == INVALID_HANDLE_VALUE || !outSha32) return 0;
    try {
        chrix_sha256::Hasher h;
        if (!h.init()) return 0;
        if (length == 0) return h.finish(outSha32) ? 1 : 0;
        std::vector<uint8_t> buf(1u << 20);
        std::vector<FILE_ALLOCATED_RANGE_BUFFER> ranges;
        if (chrix_sha256::query_allocated_ranges(file, length, ranges)) {
            uint64_t cursor = 0;
            for (const auto &r : ranges) {
                uint64_t roff = static_cast<uint64_t>(r.FileOffset.QuadPart);
                uint64_t rlen = static_cast<uint64_t>(r.Length.QuadPart);
                if (roff > cursor && !h.update_zeros(roff - cursor)) return 0;
                LARGE_INTEGER li{}; li.QuadPart = static_cast<LONGLONG>(roff);
                if (!SetFilePointerEx(file, li, nullptr, FILE_BEGIN)) return 0;
                uint64_t rem = rlen;
                while (rem) {
                    size_t want = static_cast<size_t>((std::min<uint64_t>)(buf.size(), rem));
                    if (!chrix_sha256::read_exact(file, buf.data(), want)) return 0;
                    if (!h.update(buf.data(), want)) return 0;
                    rem -= want;
                }
                cursor = roff + rlen;
            }
            if (cursor < length && !h.update_zeros(length - cursor)) return 0;
        } else {
            LARGE_INTEGER zero{};
            if (!SetFilePointerEx(file, zero, nullptr, FILE_BEGIN)) return 0;
            uint64_t rem = length;
            while (rem) {
                size_t want = static_cast<size_t>((std::min<uint64_t>)(buf.size(), rem));
                if (!chrix_sha256::read_exact(file, buf.data(), want)) return 0;
                if (!h.update(buf.data(), want)) return 0;
                rem -= want;
            }
        }
        LARGE_INTEGER zero{};
        SetFilePointerEx(file, zero, nullptr, FILE_BEGIN);
        return h.finish(outSha32) ? 1 : 0;
    } catch (...) { return 0; }
}

extern "C" __declspec(dllexport) int chrix_sha256_copy_sparse(HANDLE srcFile, HANDLE dstFile, uint64_t length, int flushDst, uint8_t *outSha32) {
    if (!srcFile || srcFile == INVALID_HANDLE_VALUE || !dstFile || dstFile == INVALID_HANDLE_VALUE || !outSha32) return 0;
    try {
        DWORD tmp = 0;
        bool dstSparse = length >= (1ULL << 20) && DeviceIoControl(dstFile, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0, &tmp, nullptr) != 0;
        LARGE_INTEGER endPos{}; endPos.QuadPart = static_cast<LONGLONG>(length);
        if (dstSparse) {
            if (!SetFilePointerEx(dstFile, endPos, nullptr, FILE_BEGIN) || !SetEndOfFile(dstFile)) return 0;
        } else {
            LARGE_INTEGER z{};
            if (!SetFilePointerEx(dstFile, z, nullptr, FILE_BEGIN) || !SetEndOfFile(dstFile)) return 0;
        }
        chrix_sha256::Hasher h;
        if (!h.init()) return 0;
        std::vector<uint8_t> buf(1u << 20);
        std::vector<FILE_ALLOCATED_RANGE_BUFFER> ranges;
        auto writeChunk = [&](uint64_t off, const uint8_t *p, size_t n) -> bool {
            if (dstSparse && !chrix_sha256::has_nonzero(p, n)) return true;
            LARGE_INTEGER li{}; li.QuadPart = static_cast<LONGLONG>(off);
            if (!SetFilePointerEx(dstFile, li, nullptr, FILE_BEGIN)) return false;
            DWORD written = 0;
            return WriteFile(dstFile, p, static_cast<DWORD>(n), &written, nullptr) && written == static_cast<DWORD>(n);
        };
        if (dstSparse && chrix_sha256::query_allocated_ranges(srcFile, length, ranges)) {
            uint64_t cursor = 0;
            for (const auto &r : ranges) {
                uint64_t roff = static_cast<uint64_t>(r.FileOffset.QuadPart);
                uint64_t rlen = static_cast<uint64_t>(r.Length.QuadPart);
                if (roff > cursor && !h.update_zeros(roff - cursor)) return 0;
                LARGE_INTEGER li{}; li.QuadPart = static_cast<LONGLONG>(roff);
                if (!SetFilePointerEx(srcFile, li, nullptr, FILE_BEGIN)) return 0;
                uint64_t off = roff, end = roff + rlen;
                while (off < end) {
                    size_t want = static_cast<size_t>((std::min<uint64_t>)(buf.size(), end - off));
                    if (!chrix_sha256::read_exact(srcFile, buf.data(), want)) return 0;
                    if (!h.update(buf.data(), want)) return 0;
                    if (!writeChunk(off, buf.data(), want)) return 0;
                    off += want;
                }
                cursor = end;
            }
            if (cursor < length && !h.update_zeros(length - cursor)) return 0;
        } else {
            LARGE_INTEGER z{};
            if (!SetFilePointerEx(srcFile, z, nullptr, FILE_BEGIN)) return 0;
            for (uint64_t off = 0; off < length;) {
                size_t want = static_cast<size_t>((std::min<uint64_t>)(buf.size(), length - off));
                if (!chrix_sha256::read_exact(srcFile, buf.data(), want)) return 0;
                if (!h.update(buf.data(), want)) return 0;
                if (!writeChunk(off, buf.data(), want)) return 0;
                off += want;
            }
        }
        if (flushDst && !FlushFileBuffers(dstFile)) return 0;
        LARGE_INTEGER z{};
        SetFilePointerEx(srcFile, z, nullptr, FILE_BEGIN);
        SetFilePointerEx(dstFile, z, nullptr, FILE_BEGIN);
        return h.finish(outSha32) ? 1 : 0;
    } catch (...) { return 0; }
}

// The launcher owns the child process. A resume grants only a read-only
// section, never a host path, file object or process handle.
extern "C" __declspec(dllexport) HANDLE chrix_live_read_view(void *job,HANDLE section){
    auto s=static_cast<Session *>(job);
    HANDLE remote=nullptr;
    if(!s||!s->child.v||!section||!DuplicateHandle(GetCurrentProcess(),section,s->child.v,&remote,SECTION_QUERY|SECTION_MAP_READ,FALSE,0))return nullptr;
    return remote;
}

namespace chrix_live {
static constexpr size_t kChunk=1u<<20;
static constexpr size_t kWordBytes=64*kChunk;

struct FileBank {
    HANDLE file;
    uint8_t *digest;
    chrix_sha256::Hasher hash{};
    bool begin(uint64_t){return hash.init();}
    bool hole(size_t n){return hash.update_zeros(n);}
    bool write(uint64_t off,const uint8_t *data,size_t n){
        if(!hash.update(data,n))return false;
        LARGE_INTEGER li{};li.QuadPart=static_cast<LONGLONG>(off);
        if(!SetFilePointerEx(file,li,nullptr,FILE_BEGIN))return false;
        DWORD written=0;
        return WriteFile(file,data,static_cast<DWORD>(n),&written,nullptr)&&written==static_cast<DWORD>(n);
    }
    bool finish(){return hash.finish(digest);}
};

// The caller supplies fresh zero-filled, committed sections. Only the Broker
// maps a shared writer, and both views must be gone before publication.
struct SectionBank {
    HANDLE section;
    uint64_t *bitmap;
    uint8_t *view=nullptr;
    struct Range {uint64_t first,end;};
    std::vector<Range> committed{};
    ~SectionBank(){if(view)UnmapViewOfFile(view);}
    bool begin(HANDLE child,uint64_t base,uint64_t size){
        view=static_cast<uint8_t *>(MapViewOfFile(section,FILE_MAP_WRITE,0,0,static_cast<SIZE_T>(size)));
        if(!view)return false;
        // Query each contiguous region once under the existing freeze barrier.
        // Cache only validated bank-relative extents, even across word boundaries.
        for(uint64_t off=0;off<size;){
            MEMORY_BASIC_INFORMATION m{};
            const uint64_t p=base+off;
            if(VirtualQueryEx(child,reinterpret_cast<LPCVOID>(p),&m,sizeof(m))!=sizeof(m))return false;
            const auto ab=reinterpret_cast<uintptr_t>(m.AllocationBase);
            const auto start=reinterpret_cast<uintptr_t>(m.BaseAddress);
            if(ab<base||ab>start||start>p||p-start>=m.RegionSize)return false;
            const uint64_t n=(std::min<uint64_t>)(size-off,m.RegionSize-(p-start));
            if(n&4095ULL)return false;
            if(m.State==MEM_COMMIT){
                if(m.Protect!=PAGE_NOACCESS)committed.push_back({off,off+n});
            }else if(m.State!=MEM_RESERVE)return false;
            off+=n;
        }
        return true;
    }
    bool finish(){
        if(!UnmapViewOfFile(view))return false;
        view=nullptr;
        return true;
    }
};

// The Worker keeps all vCPUs parked and DMA drained for this synchronous call.
// The cached regions, scratch buffers and helper threads never outlive it.
struct FrozenBanks {
    Session *s;
    uint64_t heapOrigin,ramBase,ramBytes,kernelBase,kernelBytes,freeBits;
    const std::vector<uint64_t> &freeMap;

    bool copyWord(const SectionBank &out,bool isRam,unsigned word,uint8_t *scratch) const {
        const uint64_t base=isRam?ramBase:kernelBase;
        const uint64_t first=word*kWordBytes,limit=first+kWordBytes;
        auto it=std::upper_bound(out.committed.begin(),out.committed.end(),first,
            [](uint64_t off,const SectionBank::Range &range){return off<range.end;});
        uint64_t bits=0;
        for(;it!=out.committed.end()&&it->first<limit;++it){
            const uint64_t end=(std::min)(it->end,limit);
            for(uint64_t off=(std::max)(it->first,first);off<end;){
                const uint64_t next=(std::min)(end,(off/kChunk+1)*kChunk);
                const uint64_t bit=1ULL<<((off-first)/kChunk);
                // Scratch contains only the run just read. Uncommitted and buddy-free
                // pages stay zero in the fresh section without clearing or scanning them.
                auto copyRun=[&](uint64_t from,uint64_t to){
                    SIZE_T got=0;
                    const SIZE_T len=to-from;
                    if(!ReadProcessMemory(s->child.v,reinterpret_cast<LPCVOID>(base+from),scratch,len,&got)||got!=len)return false;
                    if((bits&bit)||chrix_sha256::has_nonzero(scratch,len)){
                        std::memcpy(out.view+from,scratch,len);
                        bits|=bit;
                    }
                    return true;
                };
                uint64_t run=off;
                if(isRam&&freeBits){
                    uint64_t pfn=(base+off-heapOrigin)>>12;
                    // PFNs beyond the reported bitmap are unknown, so read the tail.
                    for(uint64_t i=off;i<next&&pfn<freeBits;i+=4096u,++pfn){
                        if(!(freeMap[pfn>>6]&(1ULL<<(pfn&63u))))continue;
                        if(i>run&&!copyRun(run,i))return false;
                        run=i+4096u;
                    }
                }
                if(run<next&&!copyRun(run,next))return false;
                off=next;
            }
        }
        out.bitmap[word]=bits;
        return true;
    }

    bool copy(SectionBank &ram,SectionBank &kernel) const {
        if(!ram.begin(s->child.v,ramBase,ramBytes)||!kernel.begin(s->child.v,kernelBase,kernelBytes))return false;
        // One task per bitmap word, including the single kernel word. The caller
        // participates in the same bounded queue as the helpers.
        const unsigned tasks=1u+static_cast<unsigned>((ramBytes-1)/kWordBytes+1);
        constexpr unsigned maxThreads=4;
        const unsigned count=(std::min)({tasks,maxThreads,(std::max)(1u,std::thread::hardware_concurrency())});
        volatile LONG nextTask=-1,failed=0;
        auto work=[&]() noexcept {
            try{
                std::unique_ptr<uint8_t[]> scratch(new uint8_t[kChunk]);
                while(!InterlockedCompareExchange(&failed,0,0)){
                    const auto task=static_cast<unsigned>(InterlockedIncrement(&nextTask));
                    if(task>=tasks)return;
                    if(!copyWord(task?ram:kernel,task!=0,task?task-1:0,scratch.get())){
                        InterlockedExchange(&failed,1);
                        return;
                    }
                }
            }catch(...){InterlockedExchange(&failed,1);}
        };
        {
            std::jthread helpers[maxThreads-1];
            for(unsigned i=1;i<count;++i){
                try{helpers[i-1]=std::jthread(work);}
                catch(...){break;} // The remaining threads drain the queue.
            }
            work();
        } // Join every helper before unmapping either writer, including on failure.
        if(failed)return false;
        const bool ramOk=ram.finish(),kernelOk=kernel.finish();
        return ramOk&&kernelOk;
    }

    bool copy(FileBank &ram,FileBank &kernel) const {
        auto captureOne=[&](unsigned bank,uint64_t base,uint64_t size,FileBank &out)->bool{
            if(!out.begin(size))return false;
            std::vector<uint8_t> chunk(kChunk);
            for(uint64_t off=0;off<size;off+=kChunk){
                size_t n=static_cast<size_t>((std::min<uint64_t>)(kChunk,size-off));
                bool anyCommitted=false;
                for(size_t i=0;i<n;){
                    MEMORY_BASIC_INFORMATION m{};
                    uint64_t p=base+off+i;
                    if(!VirtualQueryEx(s->child.v,reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(p)),&m,sizeof(m)))return false;
                    uintptr_t ab=reinterpret_cast<uintptr_t>(m.AllocationBase);
                    if(ab<static_cast<uintptr_t>(base)||ab>=static_cast<uintptr_t>(base+size)||!m.RegionSize)return false;
                    size_t avail=static_cast<size_t>((reinterpret_cast<uintptr_t>(m.BaseAddress)+m.RegionSize)-static_cast<uintptr_t>(p));
                    if(!avail)return false;
                    size_t len=n-i;if(len>avail)len=avail;
                    if(m.State==MEM_COMMIT&&m.Protect!=PAGE_NOACCESS){
                        if(!anyCommitted){std::memset(chunk.data(),0,n);anyCommitted=true;}
                        if(bank==1u||freeMap.empty()){
                            SIZE_T got=0;
                            if(!ReadProcessMemory(s->child.v,reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(p)),chunk.data()+i,len,&got)||got!=len)return false;
                        }else{
                            if(((p|len)&4095ULL)!=0ULL)return false;
                            uint64_t pfn=(p-heapOrigin)>>12;
                            size_t run=0;
                            for(size_t j=0;j<len;j+=4096u,++pfn){
                                if(pfn>=freeBits||(freeMap[static_cast<size_t>(pfn>>6)]&(1ULL<<(pfn&63u)))==0ULL)continue;
                                if(j>run){
                                    SIZE_T got=0;
                                    if(!ReadProcessMemory(s->child.v,reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(p+run)),chunk.data()+i+run,j-run,&got)||got!=(j-run))return false;
                                }
                                run=j+4096u;
                            }
                            if(run<len){
                                SIZE_T got=0;
                                if(!ReadProcessMemory(s->child.v,reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(p+run)),chunk.data()+i+run,len-run,&got)||got!=(len-run))return false;
                            }
                        }
                    }
                    i+=len;
                }
                if(!anyCommitted||!chrix_sha256::has_nonzero(chunk.data(),n)){
                    if(!out.hole(n))return false;
                }else if(!out.write(off,chunk.data(),n))return false;
            }
            return out.finish();
        };
        bool kernOk=false;
        // Join even if allocating the RAM scratch buffer throws.
        std::jthread kernThread([&](){try{kernOk=captureOne(1u,kernelBase,kernelBytes,kernel);}catch(...){kernOk=false;}});
        bool ramOk=captureOne(0u,ramBase,ramBytes,ram);
        kernThread.join();
        return ramOk&&kernOk;
    }
};

// Both outputs share the same child, bank and free-map validation.
template<class Bank>
static int capture(void *job,uint64_t heapOrigin,uint64_t ramBase,uint64_t ramBytes,
                   uint64_t kernelBase,uint64_t kernelBytes,uint64_t freeMapVa,uint64_t freeBits,
                   Bank &ram,Bank &kernel){
    static constexpr uint64_t kLiveRam=0x300000000000ULL;
    static constexpr uint64_t kLiveBase=0x301000000000ULL;
    static constexpr uint64_t kLiveKernelBytes=64ULL<<20;
    static_assert(kLiveKernelBytes==64*kChunk);
    auto s=static_cast<Session *>(job);
    if(!s||!s->child.v)return 0;
    if(ramBase!=kLiveRam||kernelBase!=kLiveBase||kernelBytes!=kLiveKernelBytes)return 0;
    if(!ramBytes||ramBytes>CHRIX_RAM_MAX_MIB*kChunk||(ramBytes&4095ULL)!=0ULL)return 0;
    if(heapOrigin>ramBase||((ramBase-heapOrigin)&4095ULL)!=0ULL)return 0;
    try{
        std::vector<uint64_t> freeMap;
        if(freeMapVa!=0ULL||freeBits!=0ULL){
            uint64_t maxPfn=(ramBase-heapOrigin+ramBytes)>>12;
            if(!freeMapVa||!freeBits||freeBits>maxPfn||(freeMapVa&7ULL)!=0ULL||
               freeMapVa<ramBase||freeMapVa>=ramBase+ramBytes)return 0;
            uint64_t words=(freeBits+63ULL)>>6;
            uint64_t mapBytes=words*8ULL;
            if(mapBytes>(ramBase+ramBytes)-freeMapVa)return 0;
            freeMap.resize(static_cast<size_t>(words));
            SIZE_T got=0;
            if(!ReadProcessMemory(s->child.v,reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(freeMapVa)),
                                  freeMap.data(),static_cast<SIZE_T>(mapBytes),&got)||got!=static_cast<SIZE_T>(mapBytes))
                return 0;
        }
        const FrozenBanks frozen{s,heapOrigin,ramBase,ramBytes,kernelBase,kernelBytes,freeBits,freeMap};
        return frozen.copy(ram,kernel)?1:0;
    }catch(...){return 0;}
}
} // namespace chrix_live

extern "C" __declspec(dllexport) int chrix_live_capture_banks(
    void *job,uint64_t heapOrigin,uint64_t ramBase,uint64_t ramBytes,
    uint64_t kernelBase,uint64_t kernelBytes,uint64_t freeMapVa,uint64_t freeBits,
    HANDLE ramFile,HANDLE kernelFile,uint8_t *outRamSha32,uint8_t *outKernelSha32){
    if(!ramFile||ramFile==INVALID_HANDLE_VALUE||!kernelFile||kernelFile==INVALID_HANDLE_VALUE||
       !outRamSha32||!outKernelSha32)return 0;
    chrix_live::FileBank ram{ramFile,outRamSha32},kernel{kernelFile,outKernelSha32};
    return chrix_live::capture(job,heapOrigin,ramBase,ramBytes,kernelBase,kernelBytes,freeMapVa,freeBits,ram,kernel);
}

extern "C" __declspec(dllexport) int chrix_live_capture_sections(
    void *job,uint64_t heapOrigin,uint64_t ramBase,uint64_t ramBytes,
    uint64_t kernelBase,uint64_t kernelBytes,uint64_t freeMapVa,uint64_t freeBits,
    HANDLE ramSection,HANDLE kernelSection,uint64_t *ramWords,uint32_t wordCount,uint64_t *kernelBitmap){
    if(!ramSection||ramSection==INVALID_HANDLE_VALUE||!kernelSection||kernelSection==INVALID_HANDLE_VALUE||
       ramSection==kernelSection||!ramWords||!kernelBitmap||!ramBytes||
       wordCount!=(ramBytes-1)/(64*chrix_live::kChunk)+1)return 0;
    uint64_t bits[(CHRIX_RAM_MAX_MIB+63u)/64u]{},kernelBits=0;
    chrix_live::SectionBank ram{ramSection,bits},kernel{kernelSection,&kernelBits};
    if(!chrix_live::capture(job,heapOrigin,ramBase,ramBytes,kernelBase,kernelBytes,freeMapVa,freeBits,ram,kernel))return 0;
    std::memcpy(ramWords,bits,wordCount*sizeof(uint64_t));
    *kernelBitmap=kernelBits;
    return 1;
}

extern "C" __declspec(dllexport) void *chrix_launch_owned_ex(const GUID *id,HANDLE guardian,uintptr_t ownerJob,const wchar_t *arguments,unsigned ram,unsigned machine,HANDLE in,HANDLE out,HANDLE req,HANDLE rsp,const ChrixLaunchOpts *opts){
    auto s=std::make_unique<Session>();try{
        if(!id||!arguments||wcslen(arguments)>1500||wcschr(arguments,L'\n')||(machine!=62&&machine!=183)||ram<CHRIX_RAM_MIN_MIB||ram>chrix_ram_max_mib(machine))return nullptr;
        s->machine=machine;
        const bool hasNetWake=opts&&opts->size==sizeof(ChrixLaunchOpts);
        const bool hasInitSec=opts&&(opts->size==sizeof(ChrixLaunchOpts)||opts->size==sizeof(ChrixLaunchOpts)-8);
        if(opts&&!hasInitSec&&opts->size!=sizeof(ChrixLaunchOpts)-24)return nullptr;
        const bool allowElevated=opts&&(opts->flags&1u)!=0;
        const bool gcLargePages=opts&&(opts->flags&2u)!=0;
        const bool standbyMode=opts&&(opts->flags&16u)!=0;
        s->standbyAvailable=standbyMode?1:0;
        s->coldDataAvailable=standbyMode?0:1;
        H token;check(!!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.v),"broker token");
        auto elevation=info(token.v,TokenElevation);
        const bool brokerElevated=((TOKEN_ELEVATION*)elevation.data())->TokenIsElevated!=0;
        if(!allowElevated)check(!brokerElevated,"start broker as ordinary user");
        const auto app=stage_path(*id);check(SUCCEEDED(DeriveAppContainerSidFromAppContainerName(profile_name(*id).c_str(),&s->sid)),"worker SID");
        auto user=info(token.v,TokenUser);std::wstring dspec=L"D:P(A;;GA;;;SY)(A;;GA;;;"+sidtext(((TOKEN_USER*)user.data())->User.Sid)+L")(A;;0x00020083;;;"+sidtext(s->sid)+L")";
        PSECURITY_DESCRIPTOR dsd=nullptr;check(!!ConvertStringSecurityDescriptorToSecurityDescriptorW(dspec.c_str(),SDDL_REVISION_1,&dsd,nullptr),"worker desktop SDDL");
        SECURITY_ATTRIBUTES dsa={sizeof(dsa),dsd,FALSE};std::wstring dname=profile_name(*id);
        s->desk=CreateDesktopW(dname.c_str(),nullptr,nullptr,0,GENERIC_ALL,&dsa);DWORD derr=GetLastError();LocalFree(dsd);SetLastError(derr);check(s->desk!=nullptr,"worker desktop");
        H outer;check(!!DuplicateHandle(guardian,(HANDLE)ownerJob,GetCurrentProcess(),&outer.v,JOB_OBJECT_QUERY|JOB_OBJECT_ASSIGN_PROCESS,FALSE,0),"lifetime job");
        s->job.v=CreateJobObjectW(nullptr,nullptr);check(s->job.v!=nullptr,"job");JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim={};lim.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS|JOB_OBJECT_LIMIT_PROCESS_MEMORY;lim.BasicLimitInformation.ActiveProcessLimit=1;
        /* Keep the historical idle cap. Only activation installs the requested RAM
         * limit, using a 64-bit MiB-to-byte conversion for either architecture. */
        lim.ProcessMemoryLimit=((SIZE_T)(standbyMode?CHRIX_STANDBY_CAP_MIB:ram)+768u)<<20;check(!!SetInformationJobObject(s->job.v,JobObjectExtendedLimitInformation,&lim,sizeof(lim)),"job limits");
        STARTUPINFOEXW si={};si.StartupInfo.cb=sizeof(si);si.StartupInfo.lpDesktop=dname.data();si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;si.StartupInfo.hStdInput=in;si.StartupInfo.hStdOutput=out;si.StartupInfo.hStdError=out;
        auto exe=app/L"Chrix.Worker.exe";
        auto readUtf8PathFile=[&](const fs::path &fp, fs::path &outP){
            std::error_code ec2;
            if(!fs::exists(fp,ec2))return false;
            HANDLE fh=CreateFileW(fp.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
            if(fh==INVALID_HANDLE_VALUE)return false;
            char fbuf[4096];DWORD rn=0;BOOL ok=ReadFile(fh,fbuf,sizeof(fbuf)-1,&rn,nullptr);CloseHandle(fh);
            if(!ok||rn==0)return false;
            fbuf[rn]=0;while(rn>0&&(fbuf[rn-1]=='\n'||fbuf[rn-1]=='\r'))fbuf[--rn]=0;
            int wlen=MultiByteToWideChar(CP_UTF8,0,fbuf,-1,nullptr,0);
            if(wlen<=1)return false;
            std::wstring ws(wlen-1,0);MultiByteToWideChar(CP_UTF8,0,fbuf,-1,ws.data(),wlen);
            outP=fs::path(ws);return true;
        };
        if(!fs::exists(exe)){
            fs::path wp=app/L"worker.path";
            readUtf8PathFile(wp,exe);
        }
        fs::path aotPath;
        if(!readUtf8PathFile(app/L"aot.path",aotPath)){
            std::error_code aec;
            if(fs::exists(app/L"chrix-aot.dll",aec))aotPath=app/L"chrix-aot.dll";
        }
        // Four pipes, optional RAM/initrd/net handles and the three jitcache sections.
        HANDLE handles[10]={in,out};DWORD handleCount=2;
        HANDLE ramSec=(!standbyMode&&opts&&opts->ramSection&&opts->ramSection!=INVALID_HANDLE_VALUE)?opts->ramSection:nullptr;
        HANDLE initSec=(!standbyMode&&hasInitSec&&opts->initrdSection&&opts->initrdSection!=INVALID_HANDLE_VALUE&&opts->initrdSize>0)?opts->initrdSection:nullptr;
        H netWakeDup;
        if(!standbyMode&&hasNetWake&&opts->netWakeEvent&&opts->netWakeEvent!=INVALID_HANDLE_VALUE){
            check(!!DuplicateHandle(GetCurrentProcess(),opts->netWakeEvent,GetCurrentProcess(),&netWakeDup.v,SYNCHRONIZE,TRUE,0),"dup net wake");
        }
        if(!standbyMode){handles[2]=req;handles[3]=rsp;handleCount=4;if(ramSec)handles[handleCount++]=ramSec;if(initSec)handles[handleCount++]=initSec;if(netWakeDup.v)handles[handleCount++]=netWakeDup.v;}
        if(!standbyMode && machine==62u){
            /* The launch plan supplies the CPU count. For legacy callers an owner-written staged
             * `vcpus.path` (AppContainer stage is read-only for the worker) wins; otherwise
             * the broker's own CHRIX_JITCACHE_VCPUS environment (never forwarded to the
             * worker) or the historical 1-vCPU default. Invalid values fail closed. */
            uint32_t trustedVcpus=opts ? (opts->flags >> 8) & 15u : 0u;
            if(!trustedVcpus){
                std::error_code vec;
                const fs::path vcpusFile=app/L"vcpus.path";
                if(fs::exists(vcpusFile,vec)){
                    fs::path vcpusText;
                    if(readUtf8PathFile(vcpusFile,vcpusText)){
                        const std::wstring vw=vcpusText.wstring();
                        if(!chrix_jc::jitcache_parse_vcpus(vw.c_str(),vw.size(),trustedVcpus))trustedVcpus=chrix_jc::invalid_vcpus;
                    }else{
                        /* Staged but unreadable or empty: fail closed instead of weakening identity. */
                        trustedVcpus=chrix_jc::invalid_vcpus;
                    }
                }
            }
            chrix_jc::prepare(exe,aotPath,s->jc,trustedVcpus);
            if(s->jc.roChildSec) handles[handleCount++]=s->jc.roChildSec;
            if(s->jc.missSec) handles[handleCount++]=s->jc.missSec;
            if(s->jc.picChildSec) handles[handleCount++]=s->jc.picChildSec;
        }
        SIZE_T size=0;InitializeProcThreadAttributeList(nullptr,3,0,&size);Attr attr;attr.v=(LPPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(),0,size);check(attr.v&&InitializeProcThreadAttributeList(attr.v,3,0,&size),"startup attributes");si.lpAttributeList=attr.v;
        HANDLE jobs[]={outer.v,s->job.v};SECURITY_CAPABILITIES caps={};caps.AppContainerSid=s->sid;
        check(!!UpdateProcThreadAttribute(attr.v,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&caps,sizeof(caps),nullptr,nullptr),"capabilities");
        check(!!UpdateProcThreadAttribute(attr.v,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,handles,handleCount*sizeof(HANDLE),nullptr,nullptr),"pipe allowlist");
        check(!!UpdateProcThreadAttribute(attr.v,0,PROC_THREAD_ATTRIBUTE_JOB_LIST,jobs,sizeof(jobs),nullptr,nullptr),"jobs at creation");
        std::wstring env;auto add=[&](const std::wstring &x){env+=x;env.push_back(0);};for(const wchar_t *key:{L"ALLUSERSPROFILE",L"APPDATA",L"DOTNET_EnableDiagnostics",L"LOCALAPPDATA",L"PATH",L"ProgramData",L"ProgramFiles",L"ProgramFiles(x86)",L"ProgramW6432",L"SystemDrive",L"SystemRoot",L"TEMP",L"TMP",L"USERPROFILE",L"windir"}){if(wcscmp(key,L"DOTNET_EnableDiagnostics")==0){add(L"DOTNET_EnableDiagnostics=0");continue;}wchar_t v[2048];DWORD n=GetEnvironmentVariableW(wcscmp(key,L"PATH")?key:L"SystemRoot",v,2048);if(n&&n<2048)add(std::wstring(key)+L"="+v+(wcscmp(key,L"PATH")?L"":L"\\System32"));}if(gcLargePages){add(L"DOTNET_GCLargePages=1");add(L"DOTNET_GCHeapHardLimit=0x10000000");}
        if(s->jc.roChildSec || s->jc.missSec){
            add(L"CHRIX_JIT_CACHE="+std::to_wstring((uintptr_t)s->jc.roChildSec)+L","+std::to_wstring(s->jc.roBytes)+L","+std::to_wstring((uintptr_t)s->jc.missSec)+L","+std::to_wstring(CHRIX_JITMISS_SEC_BYTES)+L","+std::to_wstring(s->jc.buildTag));
        }
        if(s->jc.picChildSec){
            add(L"CHRIX_JIT_PIC="+std::to_wstring((uintptr_t)s->jc.picChildSec)+L",0,"+std::to_wstring(s->jc.roBytes));
        }
        if(netWakeDup.v){
            add(L"CHRIX_NET_WAKE="+std::to_wstring((uintptr_t)netWakeDup.v));
        }
        env.push_back(0);
        std::wstring cmd;
        if(standbyMode){
            cmd=quoted(exe)+L" --standby "+std::to_wstring(machine);
        }else{
            cmd=quoted(exe)+L" --broker "+arguments+L" "+std::to_wstring((uintptr_t)rsp)+L" "+std::to_wstring((uintptr_t)req);
            if(ramSec||initSec)cmd+=L" "+std::to_wstring(ramSec?(uintptr_t)ramSec:0ULL);
            if(initSec)cmd+=L" "+std::to_wstring((uintptr_t)initSec)+L" "+std::to_wstring(opts->initrdSize);
        }
        PROCESS_INFORMATION pi={};
        const DWORD cflags=EXTENDED_STARTUPINFO_PRESENT|CREATE_UNICODE_ENVIRONMENT|CREATE_SUSPENDED|(brokerElevated?DETACHED_PROCESS:CREATE_NO_WINDOW);
        if(brokerElevated){
            // Hard security invariant: even when the broker holds admin rights,
            // drop elevation into a non-elevated Medium-IL token before spawning the zero-cap AppContainer worker.
            H dupTok,restricted;
            check(!!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY|TOKEN_DUPLICATE|TOKEN_ASSIGN_PRIMARY|TOKEN_ADJUST_DEFAULT,&dupTok.v),"broker primary token");
            check(!!CreateRestrictedToken(dupTok.v,DISABLE_MAX_PRIVILEGE|LUA_TOKEN,0,nullptr,0,nullptr,0,nullptr,&restricted.v),"drop elevation for worker");
            // Elevated UAC tokens default to Owner=BA and DefaultDacl=D:(A;;GA;;;BA)(A;;GA;;;SY), which breaks DLL init once BA becomes deny-only.
            PSID ownerSid=((TOKEN_USER*)user.data())->User.Sid;
            TOKEN_OWNER to{ownerSid};
            check(!!SetTokenInformation(restricted.v,TokenOwner,&to,sizeof(to)),"worker token owner");
            std::wstring tdSpec=L"D:(A;;GA;;;SY)(A;;GA;;;"+sidtext(ownerSid)+L")(A;;GA;;;"+sidtext(s->sid)+L")";
            PSECURITY_DESCRIPTOR tdSd=nullptr;
            check(!!ConvertStringSecurityDescriptorToSecurityDescriptorW(tdSpec.c_str(),SDDL_REVISION_1,&tdSd,nullptr),"worker default dacl sddl");
            BOOL tdPresent=FALSE,tdDef=FALSE;PACL tdAcl=nullptr;
            bool tdOk=!!GetSecurityDescriptorDacl(tdSd,&tdPresent,&tdAcl,&tdDef)&&tdPresent&&tdAcl!=nullptr;
            if(tdOk){
                TOKEN_DEFAULT_DACL tdd{tdAcl};
                tdOk=!!SetTokenInformation(restricted.v,TokenDefaultDacl,&tdd,sizeof(tdd));
            }
            DWORD tdErr=GetLastError();LocalFree(tdSd);SetLastError(tdErr);
            check(tdOk,"worker default dacl");
            BYTE medSidBuf[SECURITY_MAX_SID_SIZE]{};DWORD medSidLen=sizeof(medSidBuf);
            check(!!CreateWellKnownSid(WinMediumLabelSid,nullptr,(PSID)medSidBuf,&medSidLen),"medium integrity sid");
            TOKEN_MANDATORY_LABEL tml{};tml.Label.Sid=(PSID)medSidBuf;tml.Label.Attributes=SE_GROUP_INTEGRITY;
            check(!!SetTokenInformation(restricted.v,TokenIntegrityLevel,&tml,sizeof(tml)),"worker medium integrity");
            check(!!CreateProcessAsUserW(restricted.v,exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,cflags,env.data(),app.c_str(),&si.StartupInfo,&pi),"start worker non-elevated");
        }else{
            check(!!CreateProcessW(exe.c_str(),cmd.data(),nullptr,nullptr,TRUE,cflags,env.data(),app.c_str(),&si.StartupInfo,&pi),"start worker");
        }
        s->child.v=pi.hProcess;s->workerPid=pi.dwProcessId;H th;th.v=pi.hThread;
        H tok;check(!!OpenProcessToken(s->child.v,TOKEN_QUERY,&tok.v),"check worker token");
        auto ac=info(tok.v,TokenIsAppContainer),cp=info(tok.v,TokenCapabilities),sid=info(tok.v,TokenAppContainerSid),we=info(tok.v,TokenElevation),gr=info(tok.v,TokenGroups);
        BYTE admSidBuf[SECURITY_MAX_SID_SIZE]{};DWORD admSidLen=sizeof(admSidBuf);
        check(!!CreateWellKnownSid(WinBuiltinAdministratorsSid,nullptr,(PSID)admSidBuf,&admSidLen),"admin sid");
        const auto *tg=(const TOKEN_GROUPS*)gr.data();bool adminEnabled=false;
        for(DWORD gi=0;gi<tg->GroupCount;++gi)
            if(EqualSid(tg->Groups[gi].Sid,(PSID)admSidBuf)&&(tg->Groups[gi].Attributes&SE_GROUP_ENABLED)!=0)adminEnabled=true;
        BOOL member=FALSE;
        s->workerElevated=*(DWORD*)we.data();
        check(*(DWORD*)ac.data()==1&&((TOKEN_GROUPS*)cp.data())->GroupCount==0&&s->workerElevated==0&&!adminEnabled&&EqualSid(((TOKEN_APPCONTAINER_INFORMATION*)sid.data())->TokenAppContainer,s->sid)&&IsProcessInJob(s->child.v,s->job.v,&member)&&member&&IsProcessInJob(s->child.v,outer.v,&member)&&member,"unexpected worker privileges/jobs");
        if(!standbyMode)apply_worker_scheduling(GetCurrentProcess(),token.v,ram,ramSec!=nullptr,opts,s.get());
        check(ResumeThread(th.v)!=DWORD(-1),"resume");jc_bg_start(s.get());return s.release();
    }catch(const std::exception &e){fprintf(stderr,"[broker] launch: %s\n",e.what());return nullptr;}
}
namespace chrix_data {
static bool bind(HANDLE broker,HANDLE child,const uintptr_t *broker3,uintptr_t *child3) noexcept;
}
// Only the pool can select a Session. The entry points below supply an
// already pinned broker process and a fixed access mask, never a mask from IPC.
static int chrix_activate_standby_impl(
    void *handle,const H &brokerProc,DWORD workerAccess,unsigned ram,
    HANDLE brokerCin,HANDLE brokerCout,HANDLE brokerReq,HANDLE brokerRsp,HANDLE brokerInitrd,HANDLE brokerRamSec,
    const ChrixLaunchOpts *opts,
    uintptr_t *outChildCin,uintptr_t *outChildCout,uintptr_t *outChildReq,uintptr_t *outChildRsp,uintptr_t *outChildInitrd,uintptr_t *outChildRamSec,
    uintptr_t *outBrokerWaitHandle,uintptr_t *outLocalBrokerWaitHandle,uintptr_t *outChildNetWake,
    const uintptr_t *broker3=nullptr,uintptr_t *child3=nullptr){
    auto s=(Session*)handle;
    if(!s||!s->child.v||!brokerProc.v||ram<CHRIX_RAM_MIN_MIB||ram>chrix_ram_max_mib(s->machine)||!outChildCin||!outChildCout||!outChildReq||!outChildRsp||!outChildInitrd||!outChildRamSec||!outBrokerWaitHandle||!outLocalBrokerWaitHandle)return 0;
    try{
        if(InterlockedExchange(&s->standbyAvailable,0)!=1)return 0;
        BOOL inJob=FALSE;
        if(!s->job.v||!s->sid||s->workerElevated||!s->workerPid||GetProcessId(s->child.v)!=s->workerPid||
           !IsProcessInJob(s->child.v,s->job.v,&inJob)||!inJob||WaitForSingleObject(s->child.v,0)!=WAIT_TIMEOUT)return 0;
        // Strict same-user SID check before duplicating any handles into a pre-warmed AppContainer worker.
        H selfTok,brokerTok;
        check(!!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&selfTok.v),"pool token");
        auto selfUser=info(selfTok.v,TokenUser);
        check(!!OpenProcessToken(brokerProc.v,TOKEN_QUERY,&brokerTok.v),"broker token");
        auto brokerUser=info(brokerTok.v,TokenUser);
        check(EqualSid(((TOKEN_USER*)selfUser.data())->User.Sid,((TOKEN_USER*)brokerUser.data())->User.Sid),"cross-user standby claim refused");

        // Tighten per-session Job memory limit to requested guest RAM + 768 MiB before waking guest.
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION lim={};
        lim.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS|JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        lim.BasicLimitInformation.ActiveProcessLimit=1;
        lim.ProcessMemoryLimit=((SIZE_T)ram+768u)<<20; /* 64-bit MiB->bytes: 8192 MiB = 0x2_0000_0000 */
        check(!!SetInformationJobObject(s->job.v,JobObjectExtendedLimitInformation,&lim,sizeof(lim)),"tighten standby job memory");

        HANDLE cIn=nullptr,cOut=nullptr,cReq=nullptr,cRsp=nullptr,cInitrd=nullptr,cRam=nullptr,cNetWake=nullptr,bWait=nullptr;
        H localWait;
        check(!!DuplicateHandle(brokerProc.v,brokerCin,s->child.v,&cIn,0,FALSE,DUPLICATE_SAME_ACCESS),"dup cin");
        check(!!DuplicateHandle(brokerProc.v,brokerCout,s->child.v,&cOut,0,FALSE,DUPLICATE_SAME_ACCESS),"dup cout");
        check(!!DuplicateHandle(brokerProc.v,brokerReq,s->child.v,&cReq,0,FALSE,DUPLICATE_SAME_ACCESS),"dup req");
        check(!!DuplicateHandle(brokerProc.v,brokerRsp,s->child.v,&cRsp,0,FALSE,DUPLICATE_SAME_ACCESS),"dup rsp");
        const bool hasInitSec=opts&&(opts->size==sizeof(ChrixLaunchOpts)||opts->size==sizeof(ChrixLaunchOpts)-8)&&opts->initrdSection&&opts->initrdSection!=INVALID_HANDLE_VALUE&&opts->initrdSize>0;
        if(brokerInitrd&&brokerInitrd!=INVALID_HANDLE_VALUE){
            check(!!DuplicateHandle(brokerProc.v,brokerInitrd,s->child.v,&cInitrd,GENERIC_READ,FALSE,0),"dup initrd");
        }else if(hasInitSec){
            check(!!DuplicateHandle(brokerProc.v,opts->initrdSection,s->child.v,&cInitrd,FILE_MAP_READ|SECTION_QUERY,FALSE,0),"dup initrd section");
        }else{
            check(false,"missing initrd handle or section");
        }
        if(brokerRamSec&&brokerRamSec!=INVALID_HANDLE_VALUE)
            check(!!DuplicateHandle(brokerProc.v,brokerRamSec,s->child.v,&cRam,0,FALSE,DUPLICATE_SAME_ACCESS),"dup ram section");
        const bool hasNetWake=opts&&opts->size==sizeof(ChrixLaunchOpts);
        if(hasNetWake&&opts->netWakeEvent&&opts->netWakeEvent!=INVALID_HANDLE_VALUE)
            check(!!DuplicateHandle(brokerProc.v,opts->netWakeEvent,s->child.v,&cNetWake,SYNCHRONIZE,FALSE,0),"dup net wake");
        check(!!DuplicateHandle(GetCurrentProcess(),brokerProc.v,GetCurrentProcess(),&localWait.v,SYNCHRONIZE,FALSE,0),"dup local broker wait");

        if(opts&&(opts->size==sizeof(ChrixLaunchOpts)||opts->size==sizeof(ChrixLaunchOpts)-8||opts->size==sizeof(ChrixLaunchOpts)-24))
            apply_worker_scheduling(brokerProc.v,brokerTok.v,ram,cRam!=nullptr,opts,s);

        // Optional data plane: only ordinary standby uses this overload. Keep
        // the verified source and target process objects, never reopen by PID.
        // Failure disables the ring; activation continues with the original RPC.
        uintptr_t transferred[3]{};
        if(broker3&&child3&&workerAccess==(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION))
            chrix_data::bind(brokerProc.v,s->child.v,broker3,transferred);

        // Publish the sole remote handle last. Failure before handoff leaves
        // only local or Worker-owned handles for the pool to retire.
        check(!!DuplicateHandle(GetCurrentProcess(),s->child.v,brokerProc.v,&bWait,workerAccess,FALSE,0),"dup worker wait handle");
        *outChildCin=(uintptr_t)cIn;
        *outChildCout=(uintptr_t)cOut;
        *outChildReq=(uintptr_t)cReq;
        *outChildRsp=(uintptr_t)cRsp;
        *outChildInitrd=(uintptr_t)cInitrd;
        *outChildRamSec=(uintptr_t)cRam;
        *outBrokerWaitHandle=(uintptr_t)bWait;
        *outLocalBrokerWaitHandle=(uintptr_t)localWait.v;
        localWait.v=nullptr;
        if(outChildNetWake)*outChildNetWake=(uintptr_t)cNetWake;
        if(child3)std::copy_n(transferred,3,child3);
        return 1;
    }catch(const std::exception &e){fprintf(stderr,"[pool] activate: %s\n",e.what());return 0;}
}
#include "live-warm.hpp"

extern "C" __declspec(dllexport) int chrix_query_worker_metrics_ex(void *handle,unsigned long long *affinityOut,unsigned *priorityOut,unsigned *elevatedOut,unsigned *pidOut,unsigned *ioPrioOut,unsigned *wsBoostOut){
    auto s=(Session*)handle;if(!s)return 0;
    if(affinityOut)*affinityOut=s->appliedAffinity;
    if(priorityOut)*priorityOut=s->appliedPriority;
    if(elevatedOut)*elevatedOut=s->workerElevated;
    if(pidOut)*pidOut=s->workerPid;
    if(ioPrioOut)*ioPrioOut=s->appliedIoPriority;
    if(wsBoostOut)*wsBoostOut=s->workingSetBoosted;
    return 1;
}
extern "C" __declspec(dllexport) void *chrix_launch_owned(const GUID *id,HANDLE guardian,uintptr_t ownerJob,const wchar_t *arguments,unsigned ram,unsigned machine,HANDLE in,HANDLE out,HANDLE req,HANDLE rsp){
    return chrix_launch_owned_ex(id,guardian,ownerJob,arguments,ram,machine,in,out,req,rsp,nullptr);
}
extern "C" __declspec(dllexport) int chrix_query_worker_metrics(void *handle,unsigned long long *affinityOut,unsigned *priorityOut,unsigned *elevatedOut,unsigned *pidOut){
    auto s=(Session*)handle;if(!s)return 0;
    if(affinityOut)*affinityOut=s->appliedAffinity;
    if(priorityOut)*priorityOut=s->appliedPriority;
    if(elevatedOut)*elevatedOut=s->workerElevated;
    if(pidOut)*pidOut=s->workerPid;
    return 1;
}
extern "C" __declspec(dllexport) unsigned chrix_wait(void *handle,unsigned ms,unsigned *code){auto s=(Session*)handle;if(!s||!code)return WAIT_FAILED;auto r=WaitForSingleObject(s->child.v,ms);if(r==WAIT_OBJECT_0){DWORD c;if(!GetExitCodeProcess(s->child.v,&c))return WAIT_FAILED;*code=c;if(!s->jcCommitted){s->jcCommitted=true;jc_bg_stop(s);chrix_jc::commit_with_state(s->jc,s->jcBg);if(!s->jcReported){s->jcReported=true;chrix_log_jitcache(s->jc);}}}return r;}
extern "C" __declspec(dllexport) void chrix_close(void *handle){delete static_cast<Session*>(handle);}
