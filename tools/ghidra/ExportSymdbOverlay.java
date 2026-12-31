// Exports Ghidra analysis results as a clean civ6-symdb-overlay/1.0 JSON file.
// Usage via analyzeHeadless:
//   -scriptPath tools/ghidra -postScript ExportSymdbOverlay.java <output.overlay.json> [module_id]
//
// Designed for the mixin pipeline:
//   Pass 1 (Rust symdb-extract): PE fingerprint, sections, .pdata + chunks, exports, IAT, RTTI, hooks.
//   Pass 2 (Ghidra headless):    CFG leaf/indirect functions, strings + str_refs, recovered names & ABI.
//
//@category SymDB

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.*;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class ExportSymdbOverlay extends GhidraScript {

    private static String jsonEscape(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 2);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b");  break;
                case '\f': sb.append("\\f");  break;
                case '\n': sb.append("\\n");  break;
                case '\r': sb.append("\\r");  break;
                case '\t': sb.append("\\t");  break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static String[] mapDataType(DataType dt) {
        // Returns [abi_kind, type_expr] conforming to civ6-symdb/1.0 LL(1) grammar.
        if (dt == null) {
            return new String[]{"int", "unknown"};
        }
        if (dt instanceof TypeDef) {
            return mapDataType(((TypeDef) dt).getBaseDataType());
        }
        if (dt instanceof VoidDataType) {
            return new String[]{"void", "void"};
        }
        if (dt instanceof BooleanDataType) {
            return new String[]{"int", "bool"};
        }
        if (dt instanceof Pointer) {
            return new String[]{"ptr", "ptr<unknown>"};
        }
        if (dt instanceof AbstractFloatDataType) {
            int len = dt.getLength();
            if (len == 4) return new String[]{"float", "f32"};
            if (len == 8) return new String[]{"float", "f64"};
            return new String[]{"float", "m128"};
        }
        if (dt instanceof AbstractIntegerDataType) {
            AbstractIntegerDataType it = (AbstractIntegerDataType) dt;
            int len = it.getLength();
            boolean signed = it.isSigned();
            if (len == 1) return new String[]{"int", signed ? "i8" : "u8"};
            if (len == 2) return new String[]{"int", signed ? "i16" : "u16"};
            if (len == 4) return new String[]{"int", signed ? "i32" : "u32"};
            if (len == 8) return new String[]{"int", signed ? "i64" : "u64"};
            return new String[]{"int", "unknown"};
        }
        if (dt instanceof ghidra.program.model.data.Enum) {
            int len = dt.getLength();
            if (len == 1) return new String[]{"int", "i8"};
            if (len == 2) return new String[]{"int", "i16"};
            if (len == 8) return new String[]{"int", "i64"};
            return new String[]{"int", "i32"};
        }
        if (dt instanceof Composite) {
            return new String[]{"udt", "unknown"};
        }
        return new String[]{"int", "unknown"};
    }

    private static boolean isAutoName(String name, Symbol sym) {
        if (sym != null && sym.isDynamic()) return true;
        if (name == null || name.isEmpty()) return true;
        return name.startsWith("FUN_")
            || name.startsWith("thunk_FUN_")
            || name.startsWith("sub_")
            || name.startsWith("LAB_");
    }

    private static boolean isExec(Memory mem, Address addr) {
        MemoryBlock blk = mem.getBlock(addr);
        return blk != null && blk.isExecute();
    }

    private static boolean isReadNonExec(Memory mem, Address addr) {
        MemoryBlock blk = mem.getBlock(addr);
        return blk != null && blk.isRead() && !blk.isExecute();
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args[0].isEmpty()) {
            throw new IllegalArgumentException("Usage: ExportSymdbOverlay.java <output.overlay.json> [module_id]");
        }
        File outFile = new File(args[0]);
        String moduleId = (args.length >= 2 && !args[1].isEmpty()) ? args[1] : null;

        long imageBase = currentProgram.getImageBase().getOffset();
        Memory mem = currentProgram.getMemory();
        FunctionManager fnMgr = currentProgram.getFunctionManager();
        ReferenceManager refMgr = currentProgram.getReferenceManager();

        // 1. Collect defined strings & map references back to containing functions.
        List<String> strings = new ArrayList<>();
        Map<String, Integer> strIntern = new HashMap<>();
        Map<Long, TreeSet<Integer>> fnStrRefs = new HashMap<>();

        DataIterator dit = currentProgram.getListing().getDefinedData(true);
        while (dit.hasNext()) {
            if (monitor.isCancelled()) break;
            Data data = dit.next();
            if (!data.hasStringValue()) continue;
            Object valObj = data.getValue();
            if (!(valObj instanceof String)) continue;
            String s = (String) valObj;
            if (s.length() < 3 || s.length() > 512) continue;
            Integer sIdx = strIntern.get(s);
            if (sIdx == null) {
                sIdx = strings.size();
                strings.add(s);
                strIntern.put(s, sIdx);
            }
            ReferenceIterator refs = refMgr.getReferencesTo(data.getAddress());
            while (refs.hasNext()) {
                Reference r = refs.next();
                Function caller = fnMgr.getFunctionContaining(r.getFromAddress());
                if (caller != null && !caller.isExternal()) {
                    long fnRva = caller.getEntryPoint().getOffset() - imageBase;
                    if (fnRva > 0) {
                        fnStrRefs.computeIfAbsent(fnRva, k -> new TreeSet<>()).add(sIdx);
                    }
                }
            }
        }

        // 2. Collect non-external functions in executable sections.
        TreeMap<Long, Function> funcsByRva = new TreeMap<>();
        FunctionIterator fit = fnMgr.getFunctions(true);
        while (fit.hasNext()) {
            if (monitor.isCancelled()) break;
            Function f = fit.next();
            if (f.isExternal()) continue;
            Address entry = f.getEntryPoint();
            if (!isExec(mem, entry)) continue;
            long rva = entry.getOffset() - imageBase;
            if (rva <= 0) continue;
            funcsByRva.put(rva, f);
        }

        // 3. Collect Ghidra-labeled vftables (readable non-exec pointer arrays targeting exec functions).
        TreeMap<Long, String> vtblNames = new TreeMap<>();
        TreeMap<Long, List<Long>> vtblSlots = new TreeMap<>();
        SymbolIterator sit = currentProgram.getSymbolTable().getAllSymbols(true);
        while (sit.hasNext()) {
            if (monitor.isCancelled()) break;
            Symbol sym = sit.next();
            String sname = sym.getName();
            if (!sname.contains("vftable")) continue;
            Address addr = sym.getAddress();
            if (!isReadNonExec(mem, addr)) continue;
            long rva = addr.getOffset() - imageBase;
            if (rva <= 0 || vtblSlots.containsKey(rva)) continue;
            List<Long> slots = new ArrayList<>();
            for (int i = 0; i < 512; i++) {
                Address slotAddr = addr.add((long) i * 8L);
                if (!isReadNonExec(mem, slotAddr)) break;
                long ptrVal;
                try {
                    ptrVal = mem.getLong(slotAddr);
                } catch (Exception e) {
                    break;
                }
                long tgtRva = ptrVal - imageBase;
                if (tgtRva <= 0 || !funcsByRva.containsKey(tgtRva)) break;
                slots.add(tgtRva);
            }
            if (!slots.isEmpty()) {
                vtblNames.put(rva, sym.getName(true));
                vtblSlots.put(rva, slots);
            }
        }

        // 4. Write compact, valid civ6-symdb-overlay/1.0 JSON.
        if (outFile.getParentFile() != null) {
            outFile.getParentFile().mkdirs();
        }
        int namedCount = 0;
        int abiCount = 0;

        try (BufferedWriter w = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(outFile), StandardCharsets.UTF_8))) {
            w.write("{\"schema\":\"civ6-symdb-overlay/1.0\"");
            if (moduleId != null) {
                w.write(",\"target\":{\"module_id\":");
                w.write(jsonEscape(moduleId));
                w.write("}");
            }

            // strings[]
            w.write(",\"strings\":[");
            for (int i = 0; i < strings.size(); i++) {
                if (i > 0) w.write(',');
                w.write(jsonEscape(strings.get(i)));
            }
            w.write("]");

            // functions[]
            w.write(",\"functions\":[");
            boolean firstFn = true;
            for (Map.Entry<Long, Function> e : funcsByRva.entrySet()) {
                long rva = e.getKey();
                Function f = e.getValue();
                Symbol sym = f.getSymbol();
                String rawName = f.getName(true);
                if (rawName.startsWith("Global::")) {
                    rawName = rawName.substring("Global::".length());
                }
                boolean isUserDefined = (sym.getSource() == SourceType.USER_DEFINED);
                boolean isPeExport = sym.isExternalEntryPoint() && !isUserDefined;
                boolean named = !isAutoName(f.getName(), sym);
                if (named) namedCount++;
                String outName = named ? rawName : String.format("sub_%X", rva);

                long size = 0;
                AddressRange primaryRange = f.getBody().getRangeContaining(f.getEntryPoint());
                if (primaryRange != null) {
                    size = primaryRange.getLength();
                }

                String conf;
                if (named && isUserDefined) {
                    conf = "verified";
                } else if (named) {
                    conf = "inferred";
                } else {
                    conf = "auto";
                }

                if (!firstFn) w.write(',');
                firstFn = false;
                w.write("{\"rva\":");
                w.write(Long.toString(rva));
                w.write(",\"size\":");
                w.write(Long.toString(size));
                // Disjoint ownership: symdb-extract owns PE export identities unless the user
                // explicitly renamed the symbol in Ghidra (SourceType.USER_DEFINED).
                if (!isPeExport) {
                    w.write(",\"name\":");
                    w.write(jsonEscape(outName));
                    w.write(",\"named\":");
                    w.write(named ? "true" : "false");
                    w.write(",\"source\":\"ghidra\",\"confidence\":");
                    w.write(jsonEscape(conf));
                }

                if (f.isThunk()) {
                    w.write(",\"role\":\"thunk\"");
                }

                // Emit ABI only when Ghidra actually recovered a non-default signature.
                if (f.getSignatureSource() != SourceType.DEFAULT) {
                    abiCount++;
                    String ccName = f.getCallingConventionName();
                    boolean hasThis = "__thiscall".equals(ccName);
                    Parameter[] params = f.getParameters();
                    if (!hasThis && params.length > 0 && "this".equals(params[0].getName())) {
                        hasThis = true;
                    }
                    String[] retInfo = mapDataType(f.getReturnType());
                    String abiConf = (f.getSignatureSource() == SourceType.USER_DEFINED) ? "verified" : "inferred";

                    w.write(",\"abi\":{\"cc\":\"win64\",\"this\":");
                    w.write(hasThis ? "true" : "false");
                    w.write(",\"sret\":false,\"confidence\":");
                    w.write(jsonEscape(abiConf));
                    w.write(",\"ret\":{\"kind\":");
                    w.write(jsonEscape("udt".equals(retInfo[0]) ? "int" : retInfo[0]));
                    w.write(",\"type\":");
                    w.write(jsonEscape(retInfo[1]));
                    w.write("},\"params\":[");
                    for (int pi = 0; pi < params.length; pi++) {
                        if (pi > 0) w.write(',');
                        Parameter p = params[pi];
                        String role = (pi == 0 && hasThis) ? "this" : "arg";
                        String[] pInfo = mapDataType(p.getDataType());
                        w.write("{\"role\":");
                        w.write(jsonEscape(role));
                        w.write(",\"kind\":");
                        w.write(jsonEscape(pInfo[0]));
                        w.write(",\"type\":");
                        w.write(jsonEscape(pInfo[1]));
                        w.write('}');
                    }
                    w.write("]}");
                }

                TreeSet<Integer> srefs = fnStrRefs.get(rva);
                if (srefs != null && !srefs.isEmpty()) {
                    w.write(",\"str_refs\":[");
                    boolean firstSr = true;
                    for (int idx : srefs) {
                        if (!firstSr) w.write(',');
                        firstSr = false;
                        w.write(Integer.toString(idx));
                    }
                    w.write(']');
                }
                w.write('}');
            }
            w.write("]");

            // vtables[]
            w.write(",\"vtables\":[");
            boolean firstVt = true;
            for (Map.Entry<Long, List<Long>> ve : vtblSlots.entrySet()) {
                long rva = ve.getKey();
                List<Long> slots = ve.getValue();
                if (!firstVt) w.write(',');
                firstVt = false;
                w.write("{\"rva\":");
                w.write(Long.toString(rva));
                w.write(",\"name\":");
                w.write(jsonEscape(vtblNames.get(rva)));
                w.write(",\"source\":\"ghidra\",\"confidence\":\"verified\",\"slots\":[");
                for (int si = 0; si < slots.size(); si++) {
                    if (si > 0) w.write(',');
                    w.write("{\"index\":");
                    w.write(Integer.toString(si));
                    w.write(",\"rva\":");
                    w.write(Long.toString(slots.get(si)));
                    w.write('}');
                }
                w.write("]}");
            }
            w.write("]}\n");
        }

        println(String.format(
            "ExportSymdbOverlay: wrote %s (funcs=%d, named=%d, abi=%d, strings=%d, vtables=%d)",
            outFile.getAbsolutePath(), funcsByRva.size(), namedCount, abiCount, strings.size(), vtblSlots.size()
        ));
    }
}
