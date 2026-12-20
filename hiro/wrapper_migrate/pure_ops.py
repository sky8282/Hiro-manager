"""Integer/SIMD semantics for the predecoded isolated transformation. No decoder or snapshot loader."""
from types import SimpleNamespace
from typing import Any
X86_OP_REG=1
X86_OP_IMM=2
X86_OP_MEM=3
FS_BASE=GS_BASE=0
pages: dict[int, bytearray] = {}
icache: dict[int, Any] = {}
def rd(addr,n):
    """Execute the rd operation."""
    out=bytearray()
    while n:
        k=min(n,4096-(addr&4095)); page=pages.get(addr>>12)
        if page is None: raise RuntimeError(f'missing constant page {addr:x}')
        out.extend(page[addr&4095:(addr&4095)+k]); addr+=k; n-=k
    return bytes(out)
def wr(addr,n,val):
    """Execute the wr operation."""
    data=(val&((1<<(8*n))-1)).to_bytes(n,'little'); i=0
    while i<n:
        k=min(n-i,4096-(addr&4095)); page=pages.setdefault(addr>>12,bytearray(4096))
        page[addr&4095:(addr&4095)+k]=data[i:i+k]; addr+=k; i+=k
R=[0]*16
XMM=[0]*16
rip=0
eflags={'cf':0,'zf':0,'sf':0,'of':0}

ALIASES={}
bases=['rax','rcx','rdx','rbx','rsp','rbp','rsi','rdi','r8','r9','r10','r11','r12','r13','r14','r15']
for i,b in enumerate(bases[:8]):
    ALIASES[b]=(i,0,64)
    ALIASES['e'+b[1:]]=(i,0,32)
    ALIASES[b[1:]]=(i,0,16) if b[0] in 'abcd' else (i,0,16)
    if b in ('rax','rbx','rcx','rdx'):
        ALIASES[b[1]+'l']=(i,0,8); ALIASES[b[1]+'h']=(i,8,8)
    else:
        ALIASES[b[1:]]=(i,0,16); ALIASES[b[1:]+'l']=(i,0,8)
for i in range(8,16):
    n='r%d'%i
    ALIASES[n]=(i,0,64); ALIASES[n+'d']=(i,0,32); ALIASES[n+'w']=(i,0,16); ALIASES[n+'b']=(i,0,8)
# fix ax/cx/dx/bx aliases (16-bit: ax,cx,dx,bx)
ALIASES['ax']=(0,0,16); ALIASES['cx']=(1,0,16); ALIASES['dx']=(2,0,16); ALIASES['bx']=(3,0,16)
ALIASES['sp']=(4,0,16); ALIASES['bp']=(5,0,16); ALIASES['si']=(6,0,16); ALIASES['di']=(7,0,16)
ALIASES['spl']=(4,0,8); ALIASES['bpl']=(5,0,8); ALIASES['sil']=(6,0,8); ALIASES['dil']=(7,0,8)

def getreg(name):
    """Execute the getreg operation."""
    if name.startswith('xmm'):
        return XMM[int(name[3:])]
    i,sh,w=ALIASES[name]
    return (R[i]>>sh) & ((1<<w)-1)
def setreg(name,val):
    """Execute the setreg operation."""
    if name.startswith('xmm'):
        XMM[int(name[3:])]=val & ((1<<128)-1); return
    i,sh,w=ALIASES[name]
    mask=((1<<w)-1)<<sh
    if w==32:
        R[i]=val & 0xffffffff
    else:
        R[i]=(R[i] & ~mask) | ((val & ((1<<w)-1))<<sh)

def decode(addr):
    """Execute the decode operation."""
    return icache[addr]

def effaddr(ins, mem):
    """Execute the effaddr operation."""
    a=mem.disp
    if mem.segment!=0:
        sn=ins.reg_name(mem.segment)
        if sn=='fs': a+=FS_BASE
        elif sn=='gs': a+=GS_BASE
    if mem.base!=0:
        bn=ins.reg_name(mem.base)
        if bn=='rip': a+=ins.address+ins.size
        else: a+=getreg(bn)
    if mem.index!=0:
        a+=getreg(ins.reg_name(mem.index))*mem.scale
    a&=0xffffffffffffffff
    return a
def op_size(ins,op):
    """Execute the op size operation."""
    if op.size: return op.size
    if op.type==X86_OP_REG: return 8
    return 4
def getop(ins,op):
    """Execute the getop operation."""
    if op.type==X86_OP_REG: return getreg(ins.reg_name(op.reg))
    if op.type==X86_OP_IMM: return op.imm & ((1<<(8*op_size(ins,op)))-1)
    if op.type==X86_OP_MEM:
        return int.from_bytes(rd(effaddr(ins,op.mem),op_size(ins,op)),'little')
    raise Exception('op type')
def setop(ins,op,val):
    """Execute the setop operation."""
    if op.type==X86_OP_REG: setreg(ins.reg_name(op.reg),val)
    elif op.type==X86_OP_MEM: wr(effaddr(ins,op.mem),op_size(ins,op),val)
    else: raise Exception('set imm')

def sgn(v,w):
    """Execute the sgn operation."""
    return v-(1<<w) if v&(1<<(w-1)) else v
def mask(w):
    """Execute the mask operation."""
    return (1<<w)-1
def flags_logic(res,w):
    """Execute the flags logic operation."""
    res&=mask(w)
    eflags['zf']=1 if res==0 else 0
    eflags['sf']=1 if res&(1<<(w-1)) else 0
    eflags['cf']=0; eflags['of']=0
def flags_add(a,b,w):
    """Execute the flags add operation."""
    a&=mask(w); b&=mask(w); res=(a+b)&mask(w)
    eflags['cf']=1 if a+b>mask(w) else 0
    eflags['zf']=1 if res==0 else 0
    eflags['sf']=1 if res&(1<<(w-1)) else 0
    sa=sgn(a,w); sb=sgn(b,w); sr=sgn(res,w)
    eflags['of']=1 if sa+sb!=sr else 0
    return res
def flags_sub(a,b,w):
    """Execute the flags sub operation."""
    a&=mask(w); b&=mask(w); res=(a-b)&mask(w)
    eflags['cf']=1 if a<b else 0
    eflags['zf']=1 if res==0 else 0
    eflags['sf']=1 if res&(1<<(w-1)) else 0
    sa=sgn(a,w); sb=sgn(b,w); sr=sgn(res,w)
    eflags['of']=1 if sa-sb!=sr else 0
    return res
def cond(cc):
    """Execute the cond operation."""
    cf,zf,sf,of=eflags['cf'],eflags['zf'],eflags['sf'],eflags['of']
    if cc in ('b','c','nae'): return cf==1
    if cc in ('ae','nb','nc'): return cf==0
    if cc in ('a','nbe'): return cf==0 and zf==0
    if cc in ('be','na'): return cf==1 or zf==1
    if cc in ('e','z'): return zf==1
    if cc in ('ne','nz'): return zf==0
    if cc in ('l','nge'): return sf!=of
    if cc in ('ge','nl'): return sf==of
    if cc in ('le','ng'): return zf==1 or sf!=of
    if cc in ('g','nle'): return zf==0 and sf==of
    raise Exception('cc '+cc)

def step():
    """Execute the step operation."""
    global rip
    ins=decode(rip)
    mn=ins.mnemonic; ops=ins.operands; nxt=(rip+ins.size)&0xffffffffffffffff
    if mn=='mov' or mn=='movabs':
        w=op_size(ins,ops[0]); setop(ins,ops[0],getop(ins,ops[1]))
    elif mn=='movzx':
        v=getop(ins,ops[1]); setop(ins,ops[0],v)
    elif mn=='movsxd':
        v=getop(ins,ops[1]); w=ops[1].size or 4
        sv=sgn(v,8*w); setop(ins,ops[0],sv & mask(8*op_size(ins,ops[0])))
    elif mn=='cdqe':
        setreg('rax', sgn(R[0]&0xffffffff,32) & 0xffffffffffffffff)
    elif mn=='lea':
        a=effaddr(ins,ops[1].mem); setop(ins,ops[0],a)
    elif mn=='add':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); b=getop(ins,ops[1]); r=flags_add(a,b,w); setop(ins,ops[0],r)
    elif mn=='sub':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); b=getop(ins,ops[1]); r=flags_sub(a,b,w); setop(ins,ops[0],r)
    elif mn=='adc':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); b=getop(ins,ops[1]); cy=eflags['cf']; r=flags_add(a,b,w+1) if False else flags_add(a,b+(1<<w) if False else b,w); r=flags_add(a,b,w); r=(r+cy)&mask(w); setop(ins,ops[0],r)
    elif mn=='sbb':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); b=getop(ins,ops[1]); cy=eflags['cf']; r=flags_sub(a,b,w); r=(r-cy)&mask(w); setop(ins,ops[0],r)
    elif mn=='shrd':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); b=getop(ins,ops[1]); c=getop(ins,ops[2]) & (63 if w==64 else 31)
        r=(((a>>c)|(b<<(w-c)))&mask(w)) if c else a
        setop(ins,ops[0],r)
    elif mn=='shld':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); b=getop(ins,ops[1]); c=getop(ins,ops[2]) & (63 if w==64 else 31)
        r=(((a<<c)|(b>>(w-c)))&mask(w)) if c else a
        setop(ins,ops[0],r)
    elif mn in ('movd','movq'):
        setop(ins,ops[0],getop(ins,ops[1]))
    elif mn=='pshufd':
        src=getop(ins,ops[1]); imm=getop(ins,ops[2]) & 0xff; out=0
        for k in range(4):
            lane=(src>>(32*((imm>>(2*k))&3)))&0xffffffff; out|=lane<<(32*k)
        setop(ins,ops[0],out)
    elif mn in ('paddd','paddb','paddq','paddw','psubd','psubb','psubq','psubw'):
        a=getop(ins,ops[0]); b=getop(ins,ops[1]); es=1 if mn[-3:]=='b' or mn.endswith('b') else (2 if mn.endswith('w') else (8 if mn.endswith('q') else 4))
        out=0; m=(1<<(8*es))-1
        for k in range(16//es):
            va=(a>>(8*es*k))&m; vb=(b>>(8*es*k))&m
            vr=(va+vb)&m if mn.startswith('padd') else (va-vb)&m
            out|=vr<<(8*es*k)
        setop(ins,ops[0],out)
    elif mn in ('pxor','pand','por','pandn','xorpd','andpd','orpd','andnpd','xorps','andps','orps'):
        a=getop(ins,ops[0]); b=getop(ins,ops[1])
        if mn in ('pxor','xorpd','xorps'): r=a^b
        elif mn in ('pand','andpd','andps'): r=a&b
        elif mn in ('por','orpd','orps'): r=a|b
        else: r=(~a)&b
        setop(ins,ops[0],r)
    elif mn in ('pmulld','pmullw','pmuludq'):
        a=getop(ins,ops[0]); b=getop(ins,ops[1])
        if mn=='pmulld': es=4; n=4
        elif mn=='pmullw': es=2; n=8
        else: es=4; n=4
        m=(1<<(8*es))-1; out=0
        for k in range(n):
            va=(a>>(8*es*k))&m; vb=(b>>(8*es*k))&m
            out|=((va*vb)&m)<<(8*es*k)
        setop(ins,ops[0],out)
    elif mn in ('pmovzxdq','pmovsxdq'):
        a=getop(ins,ops[1]); d0=a&0xffffffff; d1=(a>>32)&0xffffffff
        if mn=='pmovsxdq': d0=d0-(1<<32) if d0&(1<<31) else d0; d1=d1-(1<<32) if d1&(1<<31) else d1
        setop(ins,ops[0],(d0&0xffffffffffffffff)|((d1&0xffffffffffffffff)<<64))
    elif mn in ('pextrq','pextrd','pextrw','pextrb'):
        a=getop(ins,ops[1]); idx=getop(ins,ops[2]) & 0xff
        esz={'pextrq':8,'pextrd':4,'pextrw':2,'pextrb':1}[mn]
        v=(a>>(8*esz*idx)) & ((1<<(8*esz))-1); setop(ins,ops[0],v)
    elif mn in ('pinsrq','pinsrd','pinsrw','pinsrb'):
        a=getop(ins,ops[0]); v=getop(ins,ops[1]); idx=getop(ins,ops[2]) & 0xff
        esz={'pinsrq':8,'pinsrd':4,'pinsrw':2,'pinsrb':1}[mn]; sh=8*esz*idx
        a=(a & ~(((1<<(8*esz))-1)<<sh)) | ((v & ((1<<(8*esz))-1))<<sh); setop(ins,ops[0],a)
    elif mn in ('psrldq','pslldq'):
        a=getop(ins,ops[0]); c=getop(ins,ops[1]) & 0xff
        setop(ins,ops[0], (a>>(8*c)) if mn=='psrldq' else ((a<<(8*c)) & ((1<<128)-1)))
    elif mn in ('pslld','psrld','psrad','psllq','psrlq','psllw','psrlw','psraw'):
        a=getop(ins,ops[0])
        if ops[1].type==X86_OP_IMM: cnt=getop(ins,ops[1])
        else: cnt=getop(ins,ops[1]) & 0xffffffff
        es=2 if mn.endswith('w') else (8 if mn.endswith('q') else 4); n=16//es; m=(1<<(8*es))-1
        out=0
        for k in range(n):
            v=(a>>(8*es*k))&m; c=cnt&(0xff if es==1 else 255)
            if 'll' in mn: r=(v<<c)&m
            elif 'rl' in mn: r=(v>>c)&m
            else:
                sv=v-(1<<(8*es)) if v&(1<<(8*es-1)) else v; r=(sv>>c)&m
            out|=r<<(8*es*k)
        setop(ins,ops[0],out)
    elif mn.startswith('pmovzx'):
        a=getop(ins,ops[1]); suf=mn[len('pmovzx'):]  # e.g. bw, bd, wd, wq, bq, dq
        src_bits={'b':8,'w':16,'d':32,'q':64}[suf[0]]; dst_bits={'b':8,'w':16,'d':32,'q':64}[suf[1]]
        n=min(128//dst_bits, 128//src_bits); out=0; m=(1<<dst_bits)-1
        for k in range(n):
            v=(a>>(src_bits*k)) & ((1<<src_bits)-1); out|=(v&m)<<(dst_bits*k)
        setop(ins,ops[0],out)
    elif mn.startswith('pack'):
        a=getop(ins,ops[0]); b=getop(ins,ops[1])
        if mn in ('packusdw','packssdw'): es=4; ne=2
        elif mn in ('packuswb','packsswb'): es=2; ne=4
        else: raise Exception('pack '+mn)
        signed = mn.startswith('packs'); sat_unsigned = mn.startswith('packus')
        out=0; vals=[]
        for src in (a,b):
            for k in range(16//es):
                v=(src>>(8*es*k))&((1<<(8*es))-1)
                if signed and v&(1<<(8*es-1)): v=v-(1<<(8*es))
                if sat_unsigned:
                    lo=0; hi=(1<<(8*(es//2)))-1
                else:
                    lo=-(1<<(8*(es//2)-1)); hi=(1<<(8*(es//2)-1))-1
                v=max(lo,min(hi,v)); vals.append(v & ((1<<(8*(es//2)))-1))
        for k,v in enumerate(vals): out|=v<<(8*(es//2)*k)
        setop(ins,ops[0],out)
    elif mn.startswith('punpck'):
        a=getop(ins,ops[0]); b=getop(ins,ops[1])
        es={'lbw':1,'lwd':2,'ldq':4,'lqdq':8,'hbw':1,'hwd':2,'hdq':4,'hqdq':8}[mn[6:]]
        n=16//es; out=0; hi = mn[6]=='h'
        for k in range(n//2):
            va=(a>>(8*es*(k+(n//2 if hi else 0))))&((1<<(8*es))-1)
            vb=(b>>(8*es*(k+(n//2 if hi else 0))))&((1<<(8*es))-1)
            out|=va<<(8*es*(2*k)); out|=vb<<(8*es*(2*k+1))
        setop(ins,ops[0],out)
    elif mn=='pshufb':
        a=getop(ins,ops[0]); b=getop(ins,ops[1]); out=0
        for k in range(16):
            sel=(b>>(8*k))&0xff
            v=0 if (sel&0x80) else ((a>>(8*(sel&0x0f)))&0xff)
            out|=v<<(8*k)
        setop(ins,ops[0],out)
    elif mn=='sar':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); c=getop(ins,ops[1]) & (63 if w==64 else 31)
        sa=sgn(a,w); r=(sa>>c)&mask(w)
        if c: eflags['cf']=(sa>>(c-1))&1
        eflags['zf']=1 if r==0 else 0; eflags['sf']=1 if r&(1<<(w-1)) else 0; eflags['of']=0; setop(ins,ops[0],r)
    elif mn in ('movss','movsd'):
        w=32 if mn=='movss' else 64; m=(1<<w)-1
        if ops[0].type==X86_OP_REG and ops[1].type==X86_OP_REG:
            a=getop(ins,ops[0]); b=getop(ins,ops[1]); setop(ins,ops[0],(a&~m)|(b&m))
        elif ops[0].type==X86_OP_REG:
            setop(ins,ops[0], getop(ins,ops[1]) & m)
        else:
            setop(ins,ops[0], getop(ins,ops[1]) & m)
    elif mn.startswith('pcmp'):
        a=getop(ins,ops[0]); b=getop(ins,ops[1])
        es={'b':1,'w':2,'d':4,'q':8}[mn[-1]]; n=16//es; m=(1<<(8*es))-1; out=0
        for k in range(n):
            va=(a>>(8*es*k))&m; vb=(b>>(8*es*k))&m
            if 'gt' in mn:
                sa=va-(1<<(8*es)) if va&(1<<(8*es-1)) else va; sb=vb-(1<<(8*es)) if vb&(1<<(8*es-1)) else vb; c=sa>sb
            else: c=(va==vb)
            if c: out|=m<<(8*es*k)
        setop(ins,ops[0],out)
    elif mn in ('blendvpd','blendvps','pblendvb'):
        a=getop(ins,ops[0]); b=getop(ins,ops[1]); m=XMM[0]
        if mn=='blendvpd': es=8; ne=2
        elif mn=='blendvps': es=4; ne=4
        else: es=1; ne=16
        out=0; mm=(1<<(8*es))-1
        for k in range(ne):
            bit=(m>>(8*es*k+8*es-1))&1
            v=((b if bit else a)>>(8*es*k))&mm; out|=v<<(8*es*k)
        setop(ins,ops[0],out)
    elif mn=='shufps':
        a=getop(ins,ops[0]); b=getop(ins,ops[1]); imm=getop(ins,ops[2]) & 0xff
        lanes=[(a>>(32*k))&0xffffffff for k in range(4)]+[(b>>(32*k))&0xffffffff for k in range(4)]
        sel=[imm&3,(imm>>2)&3,4+((imm>>4)&3),4+((imm>>6)&3)]
        out=0
        for k,si in enumerate(sel): out|=lanes[si]<<(32*k)
        setop(ins,ops[0],out)
    elif mn in ('pminud','pmaxud','pminub','pmaxub','pminsd','pmaxsd','pminsw','pmaxsw','pminuw','pmaxuw','pminpd','pmaxpd'):
        a=getop(ins,ops[0]); b=getop(ins,ops[1])
        es=2 if mn.endswith('w') else (8 if mn.endswith('q') or mn.endswith('pd') else (4 if mn.endswith('d') else 1))
        n=16//es; m=(1<<(8*es))-1; out=0; signed=('s' in mn[3:]) and ('us' not in mn)
        for k in range(n):
            va=(a>>(8*es*k))&m; vb=(b>>(8*es*k))&m
            if signed:
                va2=va-(1<<(8*es)) if va&(1<<(8*es-1)) else va; vb2=vb-(1<<(8*es)) if vb&(1<<(8*es-1)) else vb
            else: va2,vb2=va,vb
            if 'min' in mn: c=va2<=vb2
            else: c=va2>=vb2
            out|=(va if c else vb)<<(8*es*k)
        setop(ins,ops[0],out)
    elif mn == 'ror':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); c=getop(ins,ops[1]) % w
        r=((a>>c)|(a<<(w-c)))&mask(w) if c else a; setop(ins,ops[0],r)
    elif mn in ('nop','endbr64','pause') or mn.startswith('nop'):
        pass
    elif mn in ('xchg',):
        a=getop(ins,ops[0]); b=getop(ins,ops[1]); setop(ins,ops[0],b); setop(ins,ops[1],a)
    elif mn=='bswap':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); r=int.from_bytes((a&mask(w)).to_bytes(w,'little'),'big'); setop(ins,ops[0],r)
    elif mn=='cqo':
        R[2]=0xffffffffffffffff if (R[0]>>63) else 0
    elif mn=='cdq':
        R[2]=0xffffffff if (R[0]&0x80000000) else 0
    elif mn=='movsx':
        v=getop(ins,ops[1]); w=ops[1].size or 4; setop(ins,ops[0], sgn(v,8*w) & mask(8*op_size(ins,ops[0])))
    elif mn in ('cmpxchg','lock cmpxchg'):
        w=8*op_size(ins,ops[0]); dst=getop(ins,ops[0]); src=getop(ins,ops[1])
        acc=R[0]&mask(w)
        if acc==dst:
            eflags['zf']=1; setop(ins,ops[0],src)
        else:
            eflags['zf']=0; R[0]=(R[0]&~mask(w))|dst
    elif mn=='cmp':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); b=getop(ins,ops[1]); flags_sub(a,b,w)
    elif mn=='xor':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); b=getop(ins,ops[1]); r=(a^b)&mask(w); flags_logic(r,w); setop(ins,ops[0],r)
    elif mn=='and':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); b=getop(ins,ops[1]); r=(a&b)&mask(w); flags_logic(r,w); setop(ins,ops[0],r)
    elif mn=='or':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); b=getop(ins,ops[1]); r=(a|b)&mask(w); flags_logic(r,w); setop(ins,ops[0],r)
    elif mn=='test':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); b=getop(ins,ops[1]); flags_logic(a&b,w)
    elif mn=='shl':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); c=getop(ins,ops[1]) & (63 if w==64 else 31); cf=eflags['cf']
        if c: cf= (a>>(w-c))&1 if c<=w else 0
        r=(a<<c)&mask(w); eflags['cf']=cf; flags_logic(r,w); setop(ins,ops[0],r)
    elif mn=='shr':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); c=getop(ins,ops[1]) & (63 if w==64 else 31)
        r=(a>>c)&mask(w)
        if c: eflags['cf']=(a>>(c-1))&1
        eflags['zf']=1 if r==0 else 0; eflags['sf']=1 if r&(1<<(w-1)) else 0; eflags['of']=0; setop(ins,ops[0],r)
    elif mn=='rol':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); c=getop(ins,ops[1]) % w
        r=((a<<c)|(a>>(w-c)))&mask(w) if c else a; setop(ins,ops[0],r)
    elif mn=='imul':
        if len(ops)==3:
            w=8*op_size(ins,ops[0]); a=getop(ins,ops[1]); b=getop(ins,ops[2]); r=(a*b)&mask(w); setop(ins,ops[0],r)
        elif len(ops)==2:
            w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); b=getop(ins,ops[1]); r=(a*b)&mask(w); setop(ins,ops[0],r)
        else: raise Exception('imul form')
    elif mn=='mul':
        w=8*op_size(ins,ops[0]); a=R[0]&mask(w); b=getop(ins,ops[0]); prod=a*b
        if w==8: R[0]=(R[0]&~0xffff)|(prod&0xffff)
        else: raise Exception('mul form')
    elif mn=='div':
        sz=op_size(ins,ops[0]); d=getop(ins,ops[0])
        if sz==4:
            num=((R[2]&0xffffffff)<<32)|(R[0]&0xffffffff); q=num//d; r=num%d
            R[0]=q&0xffffffff; R[2]=r&0xffffffff
        elif sz==8:
            num=((R[2]&0xffffffffffffffff)<<64)|R[0]; q=num//d; r=num%d
            R[0]=q&0xffffffffffffffff; R[2]=r&0xffffffffffffffff
        elif sz==1:
            num=R[0]&0xffff; q=num//d; r=num%d
            R[0]=(R[0]&~0xffff)|(q&0xff)|((r&0xff)<<8)
        else: raise Exception('div form')
    elif mn=='neg':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); r=(-a)&mask(w)
        eflags['cf']=1 if a!=0 else 0; eflags['zf']=1 if r==0 else 0; eflags['sf']=1 if r&(1<<(w-1)) else 0; eflags['of']=1 if a==(1<<(w-1)) else 0; setop(ins,ops[0],r)
    elif mn=='not':
        w=8*op_size(ins,ops[0]); a=getop(ins,ops[0]); setop(ins,ops[0],(~a)&mask(w))
    elif mn in ('movaps','movapd','movdqa','movdqu','movups','movupd'):
        setop(ins,ops[0],getop(ins,ops[1]))
    elif mn=='push':
        v=getop(ins,ops[0]); R[4]=(R[4]-8)&0xffffffffffffffff; wr(R[4],8,v)
    elif mn=='pop':
        v=int.from_bytes(rd(R[4],8),'little'); R[4]+=8; setop(ins,ops[0],v)
    elif mn=='jmp':
        tgt=getop(ins,ops[0]); rip=tgt; return
    elif mn in ('je','jne','ja','jae','jb','jbe','jg','jge','jl','jle','js','jns','jz','jnz'):
        cc=mn[1:]
        if cond(cc): rip=ops[0].imm; return
    elif mn.startswith('set'):
        setop(ins,ops[0], 1 if cond(mn[3:]) else 0)
    elif mn.startswith('cmov'):
        if cond(mn[4:]): setop(ins,ops[0],getop(ins,ops[1]))
    elif mn=='call':
        tgt=getop(ins,ops[0]); R[4]=(R[4]-8)&0xffffffffffffffff; wr(R[4],8,nxt); rip=tgt; return
    elif mn=='ret':
        v=int.from_bytes(rd(R[4],8),'little'); R[4]+=8; rip=v; return
    else:
        raise Exception('unhandled mnemonic %s at %x'%(mn,rip))
    rip=nxt

