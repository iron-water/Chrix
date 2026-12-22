/* SPDX-License-Identifier: GPL-2.0-or-later
 * Linux KW_PARK owns process continuations. Its idle rendezvous has no live
 * task state on any Windows stack. A child starts __kw_resume on a new Fiber
 * per vCPU, with its own host ops, handles, TLS and JIT. No host stack is
 * serialized. All callbacks in the loaded kernel are rebound before entry.
 */
/* Stay clear of the low-address process heaps and CLR reserve ranges. */
#define LIVE_RAM ((void *)0x300000000000ULL)
#define LIVE_BASE ((void *)0x301000000000ULL)
#define LIVE_IMAGE (64u*1024u)
#define LIVE_DESC_RVA 4096u
#define LIVE_BYTES (64u*1024u*1024u)
#define LIVE_MAGIC 0x3245524f43585243ULL
#define LIVE_CHUNK (1U<<20)
/* Manifest values written by build-linux.sh. AMD64's manifest and bank ABI
 * are unchanged; an older ARM64 PE must not be mistaken for a live kernel. */
#define LIVE_PE_AMD64 0x31504b5258585243ULL
#define LIVE_PE_ARM64 0x3150524158524843ULL /* CHRXARP1 */
#define LIVE_BANK_AMD64 2U
#define LIVE_BANK_ARM64 3U

typedef struct {
    uint64_t magic,base,ram,ram_bytes,image_bytes;
    uint32_t cpus,version;
    unsigned char kernel[32];
} live_header;
typedef struct {
    live_header common;
    uint32_t machine,reserved;
} live_header_arm64;
_Static_assert(sizeof(live_header)==80&&sizeof(live_header_arm64)<=LIVE_IMAGE,"live header ABI");
static live_header *live;
static HANDLE live_ram_file;
static int live_restoring;
static HMODULE live_image, warm_kernel_image;
static entry_fn live_restart;
static uintptr_t live_hooks[3];
static int live_error(const char *operation,DWORD code){
    fprintf(stderr,"[live] %s failed (%lu)\n",operation,code);fflush(stderr);return 0;
}
static void *live_map(void *base,size_t bytes,HANDLE file,int reserve){
    if(!file)file=CreateFileMappingW(INVALID_HANDLE_VALUE,NULL,PAGE_READWRITE|(reserve?SEC_RESERVE:0),(DWORD)(bytes>>32),(DWORD)bytes,NULL);
    if(!file){live_error("create section",GetLastError());return NULL;}
    void *hold=VirtualAlloc2(GetCurrentProcess(),base,bytes,MEM_RESERVE|MEM_RESERVE_PLACEHOLDER,PAGE_NOACCESS,NULL,0);
    void *p=hold==base?MapViewOfFile3(file,GetCurrentProcess(),base,0,bytes,MEM_REPLACE_PLACEHOLDER,live_restoring?PAGE_WRITECOPY:PAGE_READWRITE,NULL,0):NULL;
    if(!p)live_error(hold?"replace placeholder":"reserve placeholder",GetLastError());
    CloseHandle(file);
    if(!p&&hold)VirtualFree(hold,0,MEM_RELEASE);
    return p;
}
__declspec(dllexport) int g3_live_prepare(HANDLE ram,HANDLE kernel){
    if(live||(!ram)!=(!kernel))return 0;
    live_restoring=ram!=NULL;live_ram_file=ram;
    live=live_map(LIVE_BASE,LIVE_BYTES,kernel,1);
    if(!live)return 0;
    if(!live_restoring&&!VirtualAlloc(live,LIVE_IMAGE,MEM_COMMIT,PAGE_READWRITE))return live_error("commit machine header",GetLastError());
    return 1;
}
static void *live_alloc_ram(size_t bytes){
    void *p=live_map(LIVE_RAM,bytes,live_ram_file,bytes>(1536ULL<<20));
    if(p&&!live_restoring&&bytes>(1536ULL<<20)){
        if(!AddVectoredExceptionHandler(1,chrix_commit_ram))return NULL;
        g_reserved_size=bytes;InterlockedExchangePointer(&g_reserved_ram,p);
    }
    return p;
}
/* Only copy writable regions from the matching installed PE. Neither the
 * descriptor nor the executable pages can be replaced by checkpoint data. */
static int live_transfer_image_data(HMODULE image,size_t bytes,int restore){
    uintptr_t base=(uintptr_t)image,end=base+bytes;
    for(uintptr_t va=base;va<end;){
        MEMORY_BASIC_INFORMATION m;
        if(!VirtualQuery((void *)va,&m,sizeof(m))||m.AllocationBase!=image||!m.RegionSize)return 0;
        size_t n=(uintptr_t)m.BaseAddress+m.RegionSize-va;if(n>end-va)n=end-va;
        if(!n)return 0;
        if(m.State==MEM_COMMIT&&(m.Protect==PAGE_READWRITE||m.Protect==PAGE_WRITECOPY)){
            BYTE *p=(BYTE *)live+LIVE_IMAGE+(va-base);
            if(restore)memcpy((void *)va,p,n);
            else{
                if(!live_restoring&&!VirtualAlloc(p,n,MEM_COMMIT,PAGE_READWRITE))return 0;
                memcpy(p,(const void *)va,n);
            }
        }
        va+=n;
    }
    return 1;
}
static int live_image_data(int restore){
    if(!live_transfer_image_data(live_image,(size_t)live->image_bytes,restore))return 0;
    uintptr_t base=(uintptr_t)live_image;
    if(!restore)for(unsigned i=0;i<3;i++)memset((BYTE *)live+LIVE_IMAGE+live_hooks[i]-base,0,sizeof(void *));
    return 1;
}
static int live_data_at(HMODULE img,uintptr_t p,uintptr_t end,size_t width){
    MEMORY_BASIC_INFORMATION m;
    return p>=(uintptr_t)img&&p<=end&&width<=end-p&&!(p&(width-1))&&
           VirtualQuery((void *)p,&m,sizeof(m))&&m.AllocationBase==img&&m.State==MEM_COMMIT&&
           (m.Protect==PAGE_READWRITE||m.Protect==PAGE_WRITECOPY);
}
/* The PE manifest is outside the linked Linux image. On an exact-address
 * remap, the shim uses a local copy of its absolute fields. The image's data
 * pointers come from the checkpoint, or from the relocated loader view for a
 * cold start at a fixed address. */
struct live_descriptor {
    struct image_desc image;
    uintptr_t ext[12];
};
_Static_assert(offsetof(struct live_descriptor,ext)==sizeof(struct image_desc),"live descriptor ABI");
static int live_image_range(HMODULE img,const void *p,size_t size,int writable){
    MEMORY_BASIC_INFORMATION m;
    if(!VirtualQuery(p,&m,sizeof(m))||m.AllocationBase!=img||m.Type!=MEM_IMAGE||m.State!=MEM_COMMIT)return 0;
    if(writable?(m.Protect!=PAGE_READWRITE&&m.Protect!=PAGE_WRITECOPY):m.Protect!=PAGE_READONLY)return 0;
    size_t offset=(uintptr_t)p-(uintptr_t)m.BaseAddress;
    return offset<m.RegionSize&&size<=m.RegionSize-offset;
}
static int live_restore_header(const struct image_desc *d,size_t size,uint64_t ram,uint64_t ram_bytes){
    uint32_t version=machine==CHRIX_MACHINE_AMD64?LIVE_BANK_AMD64:LIVE_BANK_ARM64;
    const live_header_arm64 *arm=(const live_header_arm64 *)live;
    return live->magic==LIVE_MAGIC&&live->version==version&&live->image_bytes==size&&
           live->ram==ram&&live->ram_bytes==ram_bytes&&live->cpus==smp_cpus&&!memcmp(live->kernel,d->elf_hash,32)&&
           (machine!=CHRIX_MACHINE_ARM64||(arm->machine==machine&&!arm->reserved));
}
static int live_remap_descriptor(HMODULE img,uintptr_t loaded,size_t size,struct live_descriptor *desc){
    static const size_t fields[]={
        offsetof(struct live_descriptor,image.entry),offsetof(struct live_descriptor,image.linux_start),
        offsetof(struct live_descriptor,image.kw_run),offsetof(struct live_descriptor,image.base),
        offsetof(struct live_descriptor,image.end),offsetof(struct live_descriptor,ext[1]),
        offsetof(struct live_descriptor,ext[3]),offsetof(struct live_descriptor,ext[5])
    };
    const BYTE *base=(const BYTE *)img;
    const IMAGE_DOS_HEADER *dos=(const void *)base;
    if(!live_image_range(img,base,LIVE_DESC_RVA,0)||dos->e_magic!=IMAGE_DOS_SIGNATURE||
       dos->e_lfanew<(LONG)sizeof(*dos)||(DWORD)dos->e_lfanew>LIVE_DESC_RVA-sizeof(IMAGE_NT_HEADERS64))return 0;
    const IMAGE_NT_HEADERS64 *nt=(const void *)(base+dos->e_lfanew);
    const IMAGE_OPTIONAL_HEADER64 *opt=&nt->OptionalHeader;
    /* Both guest ISAs use the host-native x64 PE. */
    if(nt->Signature!=IMAGE_NT_SIGNATURE||nt->FileHeader.Machine!=IMAGE_FILE_MACHINE_AMD64||
       nt->FileHeader.SizeOfOptionalHeader!=sizeof(*opt)||opt->Magic!=IMAGE_NT_OPTIONAL_HDR64_MAGIC||
       opt->AddressOfEntryPoint||opt->NumberOfRvaAndSizes!=IMAGE_NUMBEROF_DIRECTORY_ENTRIES||
       !(opt->DllCharacteristics&IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE)||opt->SizeOfImage>LIVE_BYTES)return 0;
    /* Only the generated, self-contained kernel PE supports an image-only view. */
    for(unsigned i=0;i<IMAGE_NUMBEROF_DIRECTORY_ENTRIES;i++)
        if(i!=IMAGE_DIRECTORY_ENTRY_BASERELOC&&(opt->DataDirectory[i].VirtualAddress||opt->DataDirectory[i].Size))return 0;
    IMAGE_DATA_DIRECTORY rel=opt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if(size>opt->SizeOfImage||!rel.VirtualAddress||rel.VirtualAddress>opt->SizeOfImage||!rel.Size||
       rel.Size>opt->SizeOfImage-rel.VirtualAddress||(rel.VirtualAddress&3u))return 0;
    const BYTE *table=base+rel.VirtualAddress;
    if(!live_image_range(img,table,rel.Size,0))return 0;
    unsigned seen=0;
    for(size_t off=0;off<rel.Size;){
        size_t remaining=rel.Size-off;
        if(remaining<sizeof(IMAGE_BASE_RELOCATION))return 0;
        const IMAGE_BASE_RELOCATION *block=(const void *)(table+off);
        DWORD page=block->VirtualAddress,bytes=block->SizeOfBlock;
        if(bytes<sizeof(*block)||bytes>remaining||(bytes&3u)||(page&4095u)||page>=size)return 0;
        const WORD *item=(const void *)(block+1);
        for(size_t i=0;i<(bytes-sizeof(*block))/sizeof(*item);i++){
            unsigned type=item[i]>>12,rva=page+(item[i]&4095u);
            if(type==IMAGE_REL_BASED_ABSOLUTE)continue;
            if(type!=IMAGE_REL_BASED_DIR64)return 0;
            if(page!=LIVE_DESC_RVA){
                if(rva>size||sizeof(uintptr_t)>size-rva||!live_image_range(img,base+rva,sizeof(uintptr_t),1))return 0;
                if(!live_restoring){
                    // SEC_IMAGE can contain relocations for the original loader view.
                    // Rebase only verified writable DIR64 slots prepared before unmap.
                    const BYTE *slot=(const BYTE *)live+LIVE_IMAGE+rva;
                    MEMORY_BASIC_INFORMATION staged;
                    if(!VirtualQuery(slot,&staged,sizeof(staged))||staged.AllocationBase!=live||staged.State!=MEM_COMMIT||
                       (uintptr_t)slot+sizeof(uintptr_t)>(uintptr_t)staged.BaseAddress+staged.RegionSize)return 0;
                    uintptr_t value;
                    memcpy(&value,slot,sizeof(value));
                    if(value<loaded||value-loaded>size)return 0;
                    value=(uintptr_t)img+(value-loaded);
                    memcpy((BYTE *)img+rva,&value,sizeof(value));
                }
                continue;
            }
            size_t field=0;
            while(field<_countof(fields)&&rva-LIVE_DESC_RVA!=fields[field])field++;
            if(field==_countof(fields)||(seen&(1u<<field)))return 0;
            seen|=1u<<field;
            BYTE *slot=(BYTE *)desc+fields[field];
            uintptr_t value;
            memcpy(&value,slot,sizeof(value));
            if(value<loaded||value-loaded>size)return 0;
            value=(uintptr_t)img+(value-loaded);
            memcpy(slot,&value,sizeof(value));
        }
        off+=bytes;
    }
    return seen==(1u<<_countof(fields))-1u;
}
static HMODULE live_map_kernel(const wchar_t *path,HMODULE loaded,const struct image_desc *d,
                               size_t ram_bytes,struct live_descriptor *desc){
    uintptr_t initial=(uintptr_t)loaded,target=(uintptr_t)live->base;
    size_t size=d->end-initial;
    if(size>LIVE_BYTES-LIVE_IMAGE||!target||(target&65535u)||target>UINTPTR_MAX-LIVE_BYTES||
       !live_restore_header(d,size,(uintptr_t)LIVE_RAM,ram_bytes)||!live_image_range(loaded,d,sizeof(*desc),0)){
        live_error("validate kernel address in checkpoint",ERROR_INVALID_DATA);return NULL;
    }
    memcpy(desc,d,sizeof(*desc));
    if(!live_restoring&&!live_transfer_image_data(loaded,size,0)){
        live_error("stage fixed-address kernel data",ERROR_INVALID_DATA);return NULL;
    }
    /* The runtime owner pins this same installed path, and LoadLibraryExW has
     * already accepted it under the worker's image load policies. */
    HANDLE file=CreateFileW(path,GENERIC_READ|GENERIC_EXECUTE,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
    if(file==INVALID_HANDLE_VALUE){live_error("open installed kernel image",GetLastError());return NULL;}
    HANDLE section=CreateFileMappingW(file,NULL,PAGE_READONLY|SEC_IMAGE,0,0,NULL);
    DWORD error=section?ERROR_SUCCESS:GetLastError();
    CloseHandle(file);
    if(!section){live_error("create installed kernel image section",error);return NULL;}
    /* Drop both loader references before mapping. The old range can overlap
     * the recorded range when Windows chose a nearby alternate address. */
    if((warm_kernel_image&&!FreeLibrary(warm_kernel_image))||!FreeLibrary(loaded)){
        error=GetLastError();CloseHandle(section);
        live_error("release initial kernel image",error);return NULL;
    }
    warm_kernel_image=NULL;
    HMODULE img=MapViewOfFile3(section,GetCurrentProcess(),(void *)target,0,0,0,PAGE_READONLY,NULL,0);
    error=img?ERROR_INVALID_ADDRESS:GetLastError();
    CloseHandle(section);
    if((uintptr_t)img!=target){
        if(img)UnmapViewOfFile(img);
        live_error("map installed kernel at checkpoint address",error);return NULL;
    }
    const struct image_desc *mapped=(const void *)(target+LIVE_DESC_RVA);
    if(!live_image_range(img,mapped,sizeof(*desc),0)||memcmp(mapped->magic,desc->image.magic,sizeof(mapped->magic))||
       memcmp(mapped->elf_hash,desc->image.elf_hash,sizeof(mapped->elf_hash))||
       !live_remap_descriptor(img,initial,size,desc)){
        UnmapViewOfFile(img);
        live_error("validate exact kernel image relocations",ERROR_BAD_EXE_FORMAT);return NULL;
    }
    return img;
}
static int live_bind(HMODULE img,const struct image_desc *d){
    uintptr_t base=(uintptr_t)img,size=d->end-base;
    const uintptr_t *ext=(const uintptr_t *)(d+1);
    uint64_t signature;
    uint32_t version;
    if(machine==CHRIX_MACHINE_AMD64){signature=LIVE_PE_AMD64;version=LIVE_BANK_AMD64;}
    else if(machine==CHRIX_MACHINE_ARM64){signature=LIVE_PE_ARM64;version=LIVE_BANK_ARM64;}
    else return 0;
    // ARM64 P1 also records the linked kernel's KW_PARK CPU ceiling.
    if(size>LIVE_BYTES-LIVE_IMAGE||ext[7]!=signature||
       (machine==CHRIX_MACHINE_ARM64&&(ext[11]<smp_cpus||ext[11]>CHRIX_MAX_CPUS))||
       ext[8]>=size||!kernel_rx(base+ext[8],img)||ext[9]>=size||ext[10]>=size||
       !live_data_at(img,ext[1],d->end,sizeof(void *))||!live_data_at(img,ext[5],d->end,sizeof(void *))||
       !live_data_at(img,base+ext[9],d->end,sizeof(void *))||!live_data_at(img,base+ext[10],d->end,sizeof(LONG)))return 0;
    live_header_arm64 *arm=(live_header_arm64 *)live;
    live_image=img;
    live_hooks[0]=ext[1];live_hooks[1]=ext[5];live_hooks[2]=base+ext[9];
    if(live_restoring){
        if(live->base!=base||!live_restore_header(d,size,ram_lo,ram_hi-ram_lo))return 0;
        if(!live_image_data(1))return 0;
        *(void (**)(struct kw_public*,uint8_t*,uint64_t,uint64_t))live_hooks[0]=g2_yield;
        *(uint64_t (**)(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t))live_hooks[1]=g3_access;
    }else{
        live->magic=LIVE_MAGIC;live->version=version;live->base=base;live->image_bytes=size;
        live->ram=ram_lo;live->ram_bytes=ram_hi-ram_lo;live->cpus=smp_cpus;memcpy(live->kernel,d->elf_hash,32);
        if(machine==CHRIX_MACHINE_ARM64){arm->machine=machine;arm->reserved=0;}
    }
    *(int (**)(int,const char *,const unsigned long long *,uint64_t))live_hooks[2]=chrix_snapshot_point;
    g_live_irq=(volatile LONG *)(base+ext[10]);
    live_restart=(entry_fn)(base+ext[8]);
    return 1;
}
static VOID WINAPI live_idle_resume(void *unused){
    (void)unused;live_restart(&ops);fatal("idle restore returned");
}
__declspec(dllexport) int g3_live_resume(void){
    if(!live||!live_restoring||!live_restart||tid!=GetCurrentThreadId()||caller)return 252;
    caller=ConvertThreadToFiberEx(NULL,FIBER_FLAG_FLOAT_SWITCH);if(!caller)return 252;
    void *first=CreateFiberEx(64*1024,1024*1024,FIBER_FLAG_FLOAT_SWITCH,live_idle_resume,NULL);
    if(!first){ConvertFiberToThread();return 252;}
    reason=255;SwitchToFiber(first);
    if(tid!=GetCurrentThreadId()||GetCurrentFiber()!=caller)return 255;
    if(parked)return 256;
    if(io_fiber)return 257;
    completed=1;return ConvertFiberToThread()?reason:255;
}
__declspec(dllexport) int g3_live_seal(void){
    if(!live||g3_hot_parked_mask()!=(1u<<smp_cpus)-1u||!live_image_data(0))return 0;
    return LIVE_BYTES;
}
/* Uncommitted pages are holes. The snapshot reader never faults them in. */
__declspec(dllexport) int g3_live_chunk(unsigned bank,uint64_t off,BYTE *dst,unsigned n){
    if(!live||!dst||bank>1||!n||n>LIVE_CHUNK||off%LIVE_CHUNK||g3_hot_parked_mask()!=(1u<<smp_cpus)-1u)return -1;
    size_t size=bank?LIVE_BYTES:ram_hi-ram_lo;
    if(off>size||n>size-off)return -1;
    uintptr_t base=bank?(uintptr_t)live:ram_lo;
    memset(dst,0,n);
    for(size_t i=0;i<n;){
        MEMORY_BASIC_INFORMATION m;uintptr_t p=base+off+i;
        if(!VirtualQuery((void *)p,&m,sizeof(m))||m.AllocationBase!=(void *)base)return -1;
        size_t available=(uintptr_t)m.BaseAddress+m.RegionSize-p;
        if(!available)return -1;
        size_t len=n-i;if(len>available)len=available;
        if(m.State==MEM_COMMIT&&m.Protect!=PAGE_NOACCESS){
            if(bank||!g_live_free_map)memcpy(dst+i,(void *)p,len);
            else{
                if((p|len)&4095u)return -1;
                // Leave buddy free pages as holes. Never read an untouched guest
                // page just to discover that it was zero. Preserve page metadata.
                uint64_t pfn=(p-ops.heap_origin)>>12;
                size_t run=0;
                for(size_t j=0;j<len;j+=4096u,pfn++){
                    if(pfn>=g_live_free_bits||!(g_live_free_map[pfn>>6]&(1ULL<<(pfn&63u))))continue;
                    if(j>run)memcpy(dst+i+run,(void *)(p+run),j-run);
                    run=j+4096u;
                }
                if(run<len)memcpy(dst+i+run,(void *)(p+run),len-run);
            }
        }
        i+=len;
    }
    return (int)n;
}
