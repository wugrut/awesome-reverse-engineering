import sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64

def disassemble_entry_point(filepath: str, instruction_count: int = 20):
    print(f"[*] Loading binary: {filepath}")
    pe = pefile.PE(filepath)

    # Determine architecture
    is_64bit = (pe.FILE_HEADER.Machine == 0x8664)
    mode = CS_MODE_64 if is_64bit else CS_MODE_32
    arch_name = "x86_64" if is_64bit else "x86 (32-bit)"

    # Resolve Entry Point addresses
    image_base = pe.OPTIONAL_HEADER.ImageBase
    ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_va = image_base + ep_rva

    print(f"[+] Architecture : {arch_name}")
    print(f"[+] Image Base   : {hex(image_base)}")
    print(f"[+] Entry Point  : RVA {hex(ep_rva)} -> Virtual Address {hex(ep_va)}")

    # Map RVA to raw file offset and read instruction bytes
    try:
        ep_offset = pe.get_offset_from_rva(ep_rva)
    except pefile.PEFormatError as err:
        print(f"[-] Failed to map Entry Point RVA to file offset: {err}")
        return

    # Read a buffer large enough for 20 instructions (max x86/x64 instruction is 15 bytes)
    max_bytes = instruction_count * 15
    with open(filepath, "rb") as f:
        f.seek(ep_offset)
        code_bytes = f.read(max_bytes)

    # Initialize Capstone disassembler
    md = Cs(CS_ARCH_X86, mode)

    print(f"\n[+] Disassembly (First {instruction_count} instructions at entry point):\n")
    print(f"  {'Address':<18} {'Bytes':<24} {'Instruction'}")
    print("  " + "-" * 60)

    count = 0
    for instr in md.disasm(code_bytes, ep_va):
        hex_bytes = " ".join(f"{b:02x}" for b in instr.bytes)
        print(f"  0x{instr.address:016x}  {hex_bytes:<22}  {instr.mnemonic:<7} {instr.op_str}")
        count += 1
        if count >= instruction_count:
            break

    if count == 0:
        print("  [-] No valid instructions could be disassembled at the entry point.")

if __name__ == "__main__":
    target_path = sys.argv[1] if len(sys.argv) > 1 else r"C:\Windows\System32\notepad.exe"
    disassemble_entry_point(target_path)
