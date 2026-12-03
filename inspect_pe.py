import sys
import math
import pefile

def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    byte_counts = [0] * 256
    for b in data:
        byte_counts[b] += 1
    for count in byte_counts:
        if count == 0:
            continue
        p = count / length
        entropy -= p * math.log2(p)
    return entropy

def inspect_binary(filepath: str):
    print(f"[*] Parsing binary: {filepath}")
    pe = pefile.PE(filepath)

    arch = "x64" if pe.FILE_HEADER.Machine == 0x8664 else "x86"
    print("\n[+] Header Summary:")
    print(f"    Architecture : {arch}")
    print(f"    Image Base   : {hex(pe.OPTIONAL_HEADER.ImageBase)}")
    print(f"    Entry Point  : {hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)}")
    print(f"    Subsystem    : {pe.OPTIONAL_HEADER.Subsystem}")

    print("\n[+] Sections & Entropy (Values > 7.0 suggest compression/packing):")
    for section in pe.sections:
        name = section.Name.decode(errors="ignore").strip("\x00")
        size = section.SizeOfRawData
        vaddr = hex(section.VirtualAddress)
        entropy = calculate_entropy(section.get_data())
        print(f"    {name:<10} | VirtAddr: {vaddr:<10} | RawSize: {size:<8} bytes | Entropy: {entropy:.2f}")

    print("\n[+] Imported Modules (First 5 shown):")
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT[:5]:
            dll_name = entry.dll.decode(errors="ignore")
            print(f"    DLL: {dll_name}")
            for imp in entry.imports[:3]:
                func_name = imp.name.decode(errors="ignore") if imp.name else f"Ordinal({imp.ordinal})"
                print(f"      - {func_name}")
            if len(entry.imports) > 3:
                print(f"      ... and {len(entry.imports) - 3} more functions")
    else:
        print("    No import directory found.")

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else r"C:\Windows\System32\notepad.exe"
    inspect_binary(target)
