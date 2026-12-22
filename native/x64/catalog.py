# SPDX-License-Identifier: GPL-2.0-or-later
"""Maintainer-only: derive operand descriptors from iced-x86 1.21.0 (MIT).
Builds and the product consume the checked-in, inspectable TSV, not iced or pip.
Decode only ALU/FP families; native templates always use fixed registers or [rdi].
"""
from pathlib import Path
from iced_x86 import Code, CpuidFeature as C, Decoder, EncodingKind, InstructionInfoFactory, MemorySizeExt, OpAccess, OpCodeOperandKind as K, Register as R, RflagsBits as F

here=Path(__file__).resolve().parent
codes={v:k for k,v in vars(Code).items() if k.isupper()};factory=InstructionInfoFactory()
features={C.FPU:0,C.FPU287:0,C.FPU387:0,C.CMOV:0,C.MMX:0,C.SSE:0,C.SSE2:0,C.SSE3:1,C.SSSE3:2,C.SSE4_1:3,C.SSE4_2:4}
read={OpAccess.READ,OpAccess.COND_READ,OpAccess.READ_WRITE,OpAccess.READ_COND_WRITE};write={OpAccess.WRITE,OpAccess.COND_WRITE,OpAccess.READ_WRITE,OpAccess.READ_COND_WRITE}
def mask(f):return sum(bit for iced,bit in [(F.CF,1),(F.PF,4),(F.AF,16),(F.ZF,64),(F.SF,128),(F.OF,2048)] if f&iced)
def valid(i):
    if i.is_invalid or i.op_code().encoding!=EncodingKind.LEGACY or not i.op_code().cpl3:return False
    fs=i.cpuid_features();return bool(fs) and all(f in features for f in fs) and any(f!=C.CMOV for f in fs)

# The assembly emitter accepts only these fixed-operand forms. State, hints,
# fences and masked stores are handled in checked C#, never passed host addresses.
managed=('FXSAVE','FXRSTOR','LDMXCSR','STMXCSR','PREFETCH','LFENCE','MFENCE','SFENCE','MASKMOV','EMMS')
env=('FLDENV','FNSTENV','FRSTOR','FNSAVE')
def gener():
    forms={};rows=[]
    for p,pre in enumerate(('', '66','f2','f3','66f2')):
        for w in range(2):
            for mp,esc in enumerate(('0f','0f38','0f3a')):
                for op in range(256):
                    for mem in (0,1):
                        for group in range(8):
                            modrm=group*8+(7 if mem else 0xc2);b=bytes.fromhex(pre+('48' if w else '')+esc)+bytes((op,modrm));i=Decoder(64,b+b'\0').decode()
                            if not valid(i) or i.len not in (len(b),len(b)+1):continue
                            name=codes[i.code];oc=i.op_code()
                            if name.startswith(managed) or not i.op_count:continue
                            # Do not interpret redundant F2/F3 prefixes as an unrelated family.
                            if p==4 and not name.startswith('CRC32_R32_RM16'):continue
                            if not oc.is_group and group!=1:continue
                            if oc.is_group and oc.group_index!=group:continue
                            g=group if oc.is_group else 8
                            kinds=oc.op_kinds();info=factory.info(i);rw=0;reg=rm=sz=0
                            for n,k in enumerate(kinds):
                                if k==K.IMM8:continue
                                field=k in (K.R32_REG,K.R64_REG,K.MM_REG,K.XMM_REG)
                                assert field or k in (K.R8_OR_MEM,K.R16_OR_MEM,K.R32_OR_MEM,K.R64_OR_MEM,K.MM_OR_MEM,K.XMM_OR_MEM,K.MM_RM,K.XMM_RM,K.MEM),(name,k)
                                value=i.op_register(n);typ={R.CL:1,R.DL:1,R.CX:2,R.DX:2,R.ECX:4,R.EDX:4,R.RCX:8,R.RDX:8,R.XMM1:16,R.XMM2:16,R.MM1:17,R.MM2:17,R.NONE:0}[value]
                                access=info.op_access(n);rw|=((1 if access in read else 0)|(2 if access in write else 0))<<(0 if field else 2)
                                if field:reg=typ
                                else:rm=typ
                            if mem:sz=MemorySizeExt.size(i.memory_size);assert sz in (1,2,4,8,16),name
                            assert not oc.is_privileged and not oc.is_input_output and not oc.is_stack_instruction
                            imm=int(K.IMM8 in kinds);assert i.len==len(b)+imm
                            # Discard ignored REX.W / legacy prefixes in the native template;
                            # decode their guest forms separately. Each table target is immutable.
                            for pp in ('','66','f2','f3','66f2'):
                                short=bytes.fromhex(pp+esc)+bytes((op,modrm));j=Decoder(64,short+b'\0').decode()
                                if j.code==i.code and j.len==len(short)+imm:b=short;break
                            implicit=1 if name.startswith(('PCMPISTRM','PCMPESTRM')) else 2 if name.startswith(('PCMPISTRI','PCMPESTRI')) else 0
                            # Intel SDM Vol. 2A, Type 4 exceptions. The four SSE4.2 string
                            # comparisons permit unaligned m128, including their REX.W forms.
                            unaligned=('MOVUPS','MOVUPD','MOVDQU','LDDQU','PCMPESTRI','PCMPESTRM','PCMPISTRI','PCMPISTRM')
                            alignment=16 if sz==16 and not name.startswith(unaligned) else 0
                            key=(p<<20)|(mp<<18)|(op<<10)|(w<<9)|(g<<1)|mem
                            mm=int(K.MM_REG in kinds or K.MM_RM in kinds or K.MM_OR_MEM in kinds)
                            forms[key]=(name,b.hex(),imm,reg,rm,sz,rw,alignment,mask(i.rflags_modified),implicit,max(features[f] for f in i.cpuid_features()),mm)
    for key,f in sorted(forms.items()):rows.append('s %x %s %s %d %d %d %d %d %d %d %d %d %d'%((key,)+f))
    for op in range(0xd8,0xe0):
        for mod in [*(i*8+7 for i in range(8)),*range(192,256)]:
            b=bytes([op,mod]);i=Decoder(64,b).decode()
            if not valid(i):continue
            oc=i.op_code();name=codes[i.code];info=factory.info(i);mem=mod<192;sz=MemorySizeExt.size(i.memory_size) if mem else 0
            if name.startswith(env):continue
            assert not oc.is_privileged and not oc.is_input_output
            acc=info.op_access(0) if mem else 0;rw=int(acc in read)|int(acc in write)*2
            rows.append('x %04x %s %s %d %d %d %d %d'%((op<<8)|mod,name,b.hex(),sz,rw,mask(i.rflags_modified),oc.is_fpu_no_wait,max(features[f] for f in i.cpuid_features())))
    return '# generated by catalog.py with iced-x86 1.21.0; see host-math.md\n'+'\n'.join(rows)+'\n'
if __name__=='__main__':
    import argparse
    ap=argparse.ArgumentParser();ap.add_argument('--check',action='store_true');a=ap.parse_args();f=here/'math-forms.tsv';v=gener()
    if a.check:assert f.read_bytes()==v.encode()
    else:f.write_bytes(v.encode())
