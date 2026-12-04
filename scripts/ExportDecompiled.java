// Exports decompiled C functions, call-graph xrefs, and symbol tables to JSON and C files.
// Native Ghidra Java post-script (compatible with Ghidra 11/12+ headless, no Jython/PyGhidra needed).
// Optional script args:
//   arg[0]: output base directory (default: <cwd>/re_output)
//   arg[1]: optional regex filter on function name or entry point (default: all)
// @category Automation

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

public class ExportDecompiled extends GhidraScript {

    private static String sanitizeFilename(String name) {
        if (name == null) {
            return "unknown";
        }
        return name.replaceAll("[^A-Za-z0-9_.-]", "_");
    }

    private static List<Map<String, Object>> buildFuncRefs(Set<Function> funcSet) {
        List<Map<String, Object>> refs = new ArrayList<>();
        for (Function ref : funcSet) {
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("name", ref.getName());
            item.put("entry_point", ref.getEntryPoint().toString());
            item.put("is_external", ref.isExternal());
            refs.add(item);
        }
        refs.sort(Comparator
            .comparing((Map<String, Object> m) -> (String) m.get("entry_point"))
            .thenComparing(m -> (String) m.get("name")));
        return refs;
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        String baseOutDir = (args != null && args.length > 0 && !args[0].trim().isEmpty())
            ? args[0].trim()
            : new File(System.getProperty("user.dir"), "re_output").getAbsolutePath();

        Pattern filterPattern = null;
        if (args != null && args.length > 1 && !args[1].trim().isEmpty()) {
            filterPattern = Pattern.compile(args[1].trim());
        }

        String progName = sanitizeFilename(currentProgram.getName());
        File targetDir = new File(baseOutDir, progName);
        if (!targetDir.exists() && !targetDir.mkdirs()) {
            throw new IllegalStateException("Failed to create output directory: " + targetDir);
        }

        Gson gson = new GsonBuilder().setPrettyPrinting().disableHtmlEscaping().create();

        // 1. Export symbols
        println("[*] Exporting symbols for " + progName + "...");
        List<Map<String, Object>> symbols = new ArrayList<>();
        SymbolTable symbolTable = currentProgram.getSymbolTable();
        SymbolIterator symIter = symbolTable.getAllSymbols(true);
        while (symIter.hasNext()) {
            if (monitor.isCancelled()) {
                break;
            }
            Symbol sym = symIter.next();
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("name", sym.getName());
            entry.put("address", sym.getAddress().toString());
            entry.put("type", sym.getSymbolType().toString());
            entry.put("namespace", sym.getParentNamespace().getName());
            entry.put("is_primary", sym.isPrimary());
            entry.put("source", sym.getSource().toString());
            symbols.add(entry);
        }
        Files.writeString(
            Path.of(targetDir.getAbsolutePath(), "symbols.json"),
            gson.toJson(symbols) + "\n",
            StandardCharsets.UTF_8);

        // 2. Decompile functions + collect call-graph xrefs
        println("[*] Decompiling functions for " + progName + "...");
        DecompInterface decomp = new DecompInterface();
        List<Map<String, Object>> functionsData = new ArrayList<>();
        StringBuilder cDump = new StringBuilder();
        cDump.append("// Decompiled C export for: ").append(currentProgram.getName()).append("\n");
        cDump.append("// Architecture: ").append(currentProgram.getLanguageID()).append("\n");
        cDump.append("// Image Base: ").append(currentProgram.getImageBase()).append("\n\n");

        int skippedExternal = 0;
        int skippedThunks = 0;

        try {
            decomp.openProgram(currentProgram);
            FunctionManager funcMgr = currentProgram.getFunctionManager();
            FunctionIterator funcIter = funcMgr.getFunctions(true);

            while (funcIter.hasNext()) {
                if (monitor.isCancelled()) {
                    break;
                }
                Function func = funcIter.next();
                if (func.isExternal()) {
                    skippedExternal++;
                    continue;
                }
                if (func.isThunk()) {
                    skippedThunks++;
                    continue;
                }

                String entryPoint = func.getEntryPoint().toString();
                String name = func.getName();
                if (filterPattern != null
                        && !filterPattern.matcher(name).find()
                        && !filterPattern.matcher(entryPoint).find()) {
                    continue;
                }

                String sig = func.getSignature().toString();
                List<Map<String, Object>> calls = buildFuncRefs(func.getCalledFunctions(monitor));
                List<Map<String, Object>> calledBy = buildFuncRefs(func.getCallingFunctions(monitor));

                String cCode;
                DecompileResults res = decomp.decompileFunction(func, 60, monitor);
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    cCode = res.getDecompiledFunction().getC();
                } else {
                    String err = (res != null) ? res.getErrorMessage() : "Unknown decompiler error";
                    cCode = "/* Decompilation failed: " + err + " */";
                }

                Map<String, Object> fObj = new LinkedHashMap<>();
                fObj.put("name", name);
                fObj.put("entry_point", entryPoint);
                fObj.put("signature", sig);
                fObj.put("size", func.getBody().getNumAddresses());
                fObj.put("calling_convention", func.getCallingConventionName());
                fObj.put("calls", calls);
                fObj.put("called_by", calledBy);
                fObj.put("c_code", cCode);
                functionsData.add(fObj);

                cDump.append("// ============================================================================\n");
                cDump.append("// Function: ").append(name).append(" @ ").append(entryPoint).append("\n");
                cDump.append("// Signature: ").append(sig).append("\n");
                cDump.append("// ============================================================================\n");
                cDump.append(cCode.trim()).append("\n\n");
            }
        } finally {
            decomp.dispose();
        }

        Files.writeString(
            Path.of(targetDir.getAbsolutePath(), "functions.json"),
            gson.toJson(functionsData) + "\n",
            StandardCharsets.UTF_8);

        Files.writeString(
            Path.of(targetDir.getAbsolutePath(), "decompiled_all.c"),
            cDump.toString(),
            StandardCharsets.UTF_8);

        // 3. Export metadata
        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("program_name", currentProgram.getName());
        metadata.put("language_id", currentProgram.getLanguageID().toString());
        metadata.put("compiler_spec", currentProgram.getCompilerSpec().getCompilerSpecID().toString());
        metadata.put("image_base", currentProgram.getImageBase().toString());
        metadata.put("executable_format", currentProgram.getExecutableFormat());
        metadata.put("function_count", functionsData.size());
        metadata.put("skipped_external_count", skippedExternal);
        metadata.put("skipped_thunk_count", skippedThunks);
        metadata.put("symbol_count", symbols.size());
        metadata.put("filter_regex", filterPattern != null ? filterPattern.pattern() : null);

        Files.writeString(
            Path.of(targetDir.getAbsolutePath(), "metadata.json"),
            gson.toJson(metadata) + "\n",
            StandardCharsets.UTF_8);

        println("[+] Export complete -> " + targetDir.getAbsolutePath());
    }
}
