# Exports decompiled C functions, call-graph xrefs, and symbol tables to JSON and C files.
# Compatible with Ghidra Headless (Jython 2.7 and PyGhidra Python 3).
# Optional script args:
#   arg[0]: output base directory (default: <cwd>/re_output)
#   arg[1]: optional regex filter on function name or entry point (default: all)
# @category Automation
# @runtime Jython

import io
import json
import os
import re
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor


try:
    _TEXT_TYPE = unicode  # noqa: F821 (Jython 2.7)
except NameError:
    _TEXT_TYPE = str


def to_text(val):
    if val is None:
        return u""
    if isinstance(val, _TEXT_TYPE):
        return val
    try:
        return val.decode("utf-8", "replace")
    except Exception:
        return _TEXT_TYPE(val)


def write_json(path, data):
    payload = json.dumps(data, indent=2, ensure_ascii=False)
    with io.open(path, "w", encoding="utf-8") as f:
        f.write(to_text(payload))
        f.write(u"\n")


def sanitize_filename(name):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", to_text(name))


def parse_args():
    args = getScriptArgs()
    if args and len(args) > 0 and to_text(args[0]).strip():
        out_dir = to_text(args[0]).strip()
    else:
        out_dir = os.path.join(os.getcwd(), "re_output")

    filter_pattern = None
    if args and len(args) > 1 and to_text(args[1]).strip():
        filter_pattern = re.compile(to_text(args[1]).strip())

    prog_name = sanitize_filename(currentProgram.getName())
    target_dir = os.path.join(out_dir, prog_name)
    if not os.path.exists(target_dir):
        os.makedirs(target_dir)
    return target_dir, filter_pattern


def export_symbols(program):
    symbol_table = program.getSymbolTable()
    symbols = []
    for sym in symbol_table.getAllSymbols(True):
        symbols.append({
            "name": to_text(sym.getName()),
            "address": to_text(sym.getAddress()),
            "type": to_text(sym.getSymbolType()),
            "namespace": to_text(sym.getParentNamespace().getName()),
            "is_primary": bool(sym.isPrimary()),
            "source": to_text(sym.getSource())
        })
    return symbols


def _func_refs(func_set):
    refs = []
    for ref in func_set:
        refs.append({
            "name": to_text(ref.getName()),
            "entry_point": to_text(ref.getEntryPoint()),
            "is_external": bool(ref.isExternal())
        })
    refs.sort(key=lambda item: (item["entry_point"], item["name"]))
    return refs


def export_functions(program, monitor, filter_pattern=None):
    decomp = DecompInterface()
    decomp.openProgram(program)

    func_mgr = program.getFunctionManager()
    functions_data = []
    skipped_thunks = 0
    skipped_external = 0
    c_lines = [
        u"// Decompiled C export for: {}".format(to_text(program.getName())),
        u"// Architecture: {}".format(to_text(program.getLanguageID())),
        u"// Image Base: {}".format(to_text(program.getImageBase())),
        u""
    ]

    try:
        for func in func_mgr.getFunctions(True):
            if monitor.isCancelled():
                break
            if func.isExternal():
                skipped_external += 1
                continue
            if func.isThunk():
                skipped_thunks += 1
                continue

            entry = to_text(func.getEntryPoint())
            name = to_text(func.getName())
            if filter_pattern and not (filter_pattern.search(name) or filter_pattern.search(entry)):
                continue

            sig = to_text(func.getSignature())
            calls = _func_refs(func.getCalledFunctions(monitor))
            called_by = _func_refs(func.getCallingFunctions(monitor))

            res = decomp.decompileFunction(func, 60, monitor)
            if res and res.decompileCompleted() and res.getDecompiledFunction():
                c_code = to_text(res.getDecompiledFunction().getC())
            else:
                err = to_text(res.getErrorMessage()) if res else u"Unknown decompiler error"
                c_code = u"/* Decompilation failed: {} */".format(err)

            functions_data.append({
                "name": name,
                "entry_point": entry,
                "signature": sig,
                "size": int(func.getBody().getNumAddresses()),
                "calling_convention": to_text(func.getCallingConventionName()),
                "calls": calls,
                "called_by": called_by,
                "c_code": c_code
            })

            c_lines.append(u"// ============================================================================")
            c_lines.append(u"// Function: {} @ {}".format(name, entry))
            c_lines.append(u"// Signature: {}".format(sig))
            c_lines.append(u"// ============================================================================")
            c_lines.append(c_code.strip())
            c_lines.append(u"")
    finally:
        decomp.dispose()

    stats = {
        "skipped_external": skipped_external,
        "skipped_thunks": skipped_thunks
    }
    return functions_data, u"\n".join(c_lines) + u"\n", stats


def main():
    monitor = ConsoleTaskMonitor()
    target_dir, filter_pattern = parse_args()
    prog_name = sanitize_filename(currentProgram.getName())

    print("[*] Exporting symbols for {}...".format(prog_name))
    symbols = export_symbols(currentProgram)
    write_json(os.path.join(target_dir, "symbols.json"), symbols)

    print("[*] Decompiling functions for {}...".format(prog_name))
    functions_data, c_dump, stats = export_functions(currentProgram, monitor, filter_pattern)

    write_json(os.path.join(target_dir, "functions.json"), functions_data)

    funcs_c_path = os.path.join(target_dir, "decompiled_all.c")
    with io.open(funcs_c_path, "w", encoding="utf-8") as f:
        f.write(c_dump)

    metadata = {
        "program_name": to_text(currentProgram.getName()),
        "language_id": to_text(currentProgram.getLanguageID()),
        "compiler_spec": to_text(currentProgram.getCompilerSpec().getCompilerSpecID()),
        "image_base": to_text(currentProgram.getImageBase()),
        "executable_format": to_text(currentProgram.getExecutableFormat()),
        "function_count": len(functions_data),
        "skipped_external_count": stats["skipped_external"],
        "skipped_thunk_count": stats["skipped_thunks"],
        "symbol_count": len(symbols),
        "filter_regex": to_text(filter_pattern.pattern) if filter_pattern else None
    }
    write_json(os.path.join(target_dir, "metadata.json"), metadata)

    print("[+] Export complete -> {}".format(target_dir))


if __name__ == "__main__":
    main()
