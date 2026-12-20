"""Pure Python execution of the isolated table transformation."""
import gzip
import json
import importlib.util
from typing import Any
from pathlib import Path
from types import SimpleNamespace
from functools import lru_cache
ROOT=Path(__file__).resolve().parent
class Instruction(SimpleNamespace):
    """Execute the Instruction operation."""
    def reg_name(self, name):
        """Execute the reg name operation."""
        return name
@lru_cache(maxsize=1)
def _program():
    data=json.loads(gzip.decompress((ROOT/"xform_program.json.gz").read_bytes()))
    cache={}
    for key,value in data["instructions"].items():
        ops=[]
        for op in value["operands"]:
            if "mem" in op: op["mem"]=SimpleNamespace(**op["mem"])
            ops.append(SimpleNamespace(**op))
        value["operands"]=ops; cache[int(key)]=Instruction(**value)
    pages={int(a)>>12:bytes.fromhex(v) for a,v in data["pages"].items()}
    for a,v in data["constants"].items():
        a=int(a); p=bytearray(pages.get(a>>12,bytes(4096))); p[a&4095]=v; pages[a>>12]=bytes(p)
    return data,cache,pages
def xform_ct(ca60: bytes, iv: bytes, ct: bytes) -> bytes:
    """Execute the xform ct operation."""
    if len(ca60)!=16 or len(iv)!=16 or not ct or len(ct)%16:
        raise ValueError("invalid ca60/iv/ct length")
    data,cache,pages=_program()
    spec=importlib.util.spec_from_file_location("_pure_ops_instance",ROOT/"pure_ops.py")
    assert spec is not None and spec.loader is not None
    machine: Any=importlib.util.module_from_spec(spec); spec.loader.exec_module(machine)
    machine.icache=cache; machine.pages={a:bytearray(v) for a,v in pages.items()}
    machine.FS_BASE=data["fs"]; machine.GS_BASE=data["gs"]
    machine.R[:]=data["regs"]; machine.rip=data["z"]+0x60af9
    def put(a,b):
        """Execute the put operation."""
        machine.wr(a,len(b),int.from_bytes(b,"little"))
    put(0x74A69A8FCA60,ca60); put(0x74A69A8FCA70,iv); put(0x74A69A1F3239,ct)
    machine.wr(data["rbp"]-0x38,8,0x13BC58CD+len(ct))
    machine.wr(data["rbp"]-0x30,8,0x74A69A1F3239)
    stop=data["z"]+0x764cc; steps=0
    while machine.rip!=stop:
        try: machine.step()
        except Exception as e: raise RuntimeError((steps,hex(machine.rip-data[chr(122)]))) from e
        steps+=1
        if steps>2000000+len(ct)*10000: raise RuntimeError("transform step limit")
    return machine.rd(data["regs"][0],len(ct))
