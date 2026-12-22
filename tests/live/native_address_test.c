/* SPDX-License-Identifier: GPL-2.0-or-later
 * Compile with the generated G3 shim and run from a directory whose kernel.path
 * points to the matching installed guest kernel. Never enter a synthetic guest.
 */
#include "g3shim.c"

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr,"line %d: %s (%lu)\n",__LINE__,#expr,GetLastError()); return 1; } } while (0)

int wmain(int argc,wchar_t **argv){
    if(argc!=3||(wcscmp(argv[1],L"amd64")&&wcscmp(argv[1],L"arm64")))return 2;
    int same_base=!wcscmp(argv[2],L"same"),occupied=!wcscmp(argv[2],L"occupied");
    int bad_digest=!wcscmp(argv[2],L"digest"),bad_isa=!wcscmp(argv[2],L"isa");
    int unaligned=!wcscmp(argv[2],L"unaligned");
    int reject=occupied||bad_digest||bad_isa||unaligned;
    if(!same_base&&!reject&&wcscmp(argv[2],L"different"))return 2;

    unsigned guest=wcscmp(argv[1],L"amd64")?CHRIX_MACHINE_ARM64:CHRIX_MACHINE_AMD64;
    g3_begin_startup_async(guest,NULL,0);
    CHECK(g3_finish_machine_async(guest));
    HMODULE initial=GetModuleHandleW(L"chrix-kernel.dll");
    CHECK(initial);
    uintptr_t initial_base=(uintptr_t)initial;
    const struct image_desc *d=(const void *)(initial_base+4096);
    const uintptr_t *ext=(const uintptr_t *)(d+1);
    uintptr_t start=(d->end+65535u)&~(uintptr_t)65535u;
    size_t image_bytes=d->end-initial_base,ram_bytes=(48u<<20)-(start-d->base);
    uintptr_t text_rva=d->entry-initial_base,timer_rva=ext[3]-initial_base;
    CHECK(d->base==initial_base+65536u&&timer_rva<image_bytes);

    void *reservation=VirtualAlloc(NULL,image_bytes+65536u,MEM_RESERVE,PAGE_NOACCESS);
    CHECK(reservation&&reservation!=initial);
    uintptr_t target=same_base?initial_base:(uintptr_t)reservation;
    if(unaligned)target++;

    HANDLE kernel=CreateFileMappingW(INVALID_HANDLE_VALUE,NULL,PAGE_READWRITE,0,LIVE_BYTES,NULL);
    HANDLE ram=CreateFileMappingW(INVALID_HANDLE_VALUE,NULL,PAGE_READWRITE,0,(DWORD)ram_bytes,NULL);
    CHECK(kernel&&ram);
    live_header_arm64 *bank=MapViewOfFile(kernel,FILE_MAP_WRITE,0,0,LIVE_BYTES);
    CHECK(bank);
    bank->common=(live_header){.magic=LIVE_MAGIC,.base=target,.ram=(uintptr_t)LIVE_RAM,
        .ram_bytes=ram_bytes,.image_bytes=image_bytes,.cpus=1,
        .version=guest==CHRIX_MACHINE_AMD64?LIVE_BANK_AMD64:LIVE_BANK_ARM64};
    bank->machine=guest;
    memcpy(bank->common.kernel,d->elf_hash,sizeof(d->elf_hash));
    if(bad_digest)bank->common.kernel[0]^=1u;
    if(bad_isa){bank->common.version=guest==CHRIX_MACHINE_AMD64?LIVE_BANK_ARM64:LIVE_BANK_AMD64;bank->machine^=1u;}
    uint64_t marker=0x1122334455667788ULL;
    memcpy((BYTE *)bank+LIVE_IMAGE+timer_rva,&marker,sizeof(marker));
    CHECK(UnmapViewOfFile(bank));

    const BYTE *original=MapViewOfFile(kernel,FILE_MAP_READ,0,0,LIVE_BYTES);
    CHECK(original);
    HANDLE read_ram=NULL,read_kernel=NULL,process=GetCurrentProcess();
    CHECK(DuplicateHandle(process,ram,process,&read_ram,SECTION_QUERY|SECTION_MAP_READ,FALSE,0));
    CHECK(DuplicateHandle(process,kernel,process,&read_kernel,SECTION_QUERY|SECTION_MAP_READ,FALSE,0));
    CloseHandle(ram);CloseHandle(kernel);
    CHECK(g3_live_prepare(read_ram,read_kernel));
    if(!occupied)CHECK(VirtualFree(reservation,0,MEM_RELEASE));
    int rc=g2_boot((const unsigned char *)"i",1,"",48,NULL,NULL);
    printf("%ls %ls initial=%p original=%p rc=%d\n",argv[1],argv[2],(void *)initial_base,(void *)target,rc);
    CHECK(rc==(reject?252:258));
    if(reject){
        MEMORY_BASIC_INFORMATION m;
        CHECK(VirtualQuery((void *)target,&m,sizeof(m)));
        CHECK(occupied?(m.State==MEM_RESERVE&&m.AllocationBase==reservation):m.State==MEM_FREE);
        CHECK(!live_restart);
    }else{
        CHECK((uintptr_t)live_image==target&&ram_lo==(uintptr_t)LIVE_RAM);
        CHECK(entry==(entry_fn)(target+text_rva)&&kernel_rx((uintptr_t)entry,live_image));
        CHECK(live_image_range(live_image,(void *)(target+LIVE_DESC_RVA),sizeof(struct live_descriptor),0));
        CHECK(same_base||!GetModuleHandleW(L"chrix-kernel.dll"));
        CHECK(next_timer_ns==(const volatile int64_t *)(target+timer_rva)&&*next_timer_ns==(int64_t)marker);
        *(int64_t *)(target+timer_rva)=0;
        CHECK(!memcmp(original+LIVE_IMAGE+timer_rva,&marker,sizeof(marker)));
        CHECK(((const live_header *)original)->base==target);
    }
    CHECK(UnmapViewOfFile(original));
    return 0;
}
