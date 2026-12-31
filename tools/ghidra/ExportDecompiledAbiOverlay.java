// Decompiles a targeted list of function RVAs using Ghidra's DecompInterface
// and exports recovered Win64 ABI signatures as a clean civ6-symdb-overlay/1.0 JSON file.
//
// Usage via analyzeHeadless:
//   -scriptPath tools/ghidra -postScript ExportDecompiledAbiOverlay.java <rva_list.txt> <out.overlay.json> [module_id]
//
// Win64 ABI slot recovery:
//   - Inspects HighFunction.getFunctionPrototype() + VariableStorage registers/stack offsets.
//   - Fills skipped lower Win64 ABI slots (e.g. unused RCX when RDX is read) so ABI arity and
//     parameter slot indices match C++ calling-convention function-pointer signatures 1-to-1.
//   - Emits all recovered ABIs with confidence="inferred" (never overwrites verified entries).
//
//@category SymDB

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.FunctionPrototype;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.HighSymbol;
import ghidra.program.model.symbol.FlowType;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class ExportDecompiledAbiOverlay extends GhidraScript {

    private static String jsonEscape(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 2);
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n");  break;
                case '\r': sb.append("\\r");  break;
                case '\t': sb.append("\\t");  break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        sb.append('"');
        return sb.toString();
    }

    private static String[] mapDataType(DataType dt) {
        if (dt == null) return new String[]{"int", "unknown"};
        if (dt instanceof TypeDef) return mapDataType(((TypeDef) dt).getBaseDataType());
        if (dt instanceof VoidDataType) return new String[]{"void", "void"};
        if (dt instanceof BooleanDataType) return new String[]{"int", "bool"};
        if (dt instanceof Pointer) return new String[]{"ptr", "ptr<unknown>"};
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
        // Undefined4 / Undefined8 / etc.
        int len = dt.getLength();
        if (len == 1) return new String[]{"int", "u8"};
        if (len == 2) return new String[]{"int", "u16"};
        if (len == 4) return new String[]{"int", "u32"};
        if (len == 8) return new String[]{"int", "u64"};
        return new String[]{"int", "unknown"};
    }

    private static int win64RegSlot(String regName) {
        String r = regName.toUpperCase();
        if (r.equals("RCX") || r.equals("ECX") || r.equals("CX") || r.equals("CL") || r.startsWith("XMM0") || r.startsWith("YMM0")) return 0;
        if (r.equals("RDX") || r.equals("EDX") || r.equals("DX") || r.equals("DL") || r.startsWith("XMM1") || r.startsWith("YMM1")) return 1;
        if (r.equals("R8")  || r.equals("R8D") || r.equals("R8W") || r.equals("R8B") || r.startsWith("XMM2") || r.startsWith("YMM2")) return 2;
        if (r.equals("R9")  || r.equals("R9D") || r.equals("R9W") || r.equals("R9B") || r.startsWith("XMM3") || r.startsWith("YMM3")) return 3;
        return -1;
    }

    private static boolean isXmmReg(String regName) {
        String r = regName.toUpperCase();
        return r.startsWith("XMM") || r.startsWith("YMM");
    }

    private static class SlotInfo {
        String kind;      // ptr | int | float | udt
        String typeExpr;  // ptr<unknown> | i32 | f32 | ...
        String passMode;  // reg_gpr | reg_xmm | stack
        Long stackOffset; // >= 32 when passMode == "stack"
    }

    private static List<Long> loadTargetRvas(File f) throws IOException {
        TreeSet<Long> set = new TreeSet<>();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("#")) continue;
                int sp = line.indexOf(' ');
                if (sp > 0) line = line.substring(0, sp);
                long val = line.startsWith("0x") || line.startsWith("0X")
                    ? Long.parseLong(line.substring(2), 16)
                    : Long.parseLong(line, 10);
                if (val > 0) set.add(val);
            }
        }
        return new ArrayList<>(set);
    }

    private static class AsmTailInfo {
        Function tailTarget;
        Function firstDirectCall;
        boolean hasCall;
        boolean adjustsStack;
        boolean writesXmm0Float;
        boolean writesXmm0Double;
        Set<Integer> writtenParamSlots = new HashSet<>();
        Set<Integer> writtenBeforeFirstCall = new HashSet<>();
        Set<Integer> readBeforeWriteSlots = new HashSet<>();
    }

    private static AsmTailInfo inspectAsm(Program prog, Function fn) {
        AsmTailInfo info = new AsmTailInfo();
        Listing listing = prog.getListing();
        FunctionManager fnMgr = prog.getFunctionManager();
        InstructionIterator it = listing.getInstructions(fn.getBody(), true);
        Instruction prev1 = null, prev2 = null, prev3 = null;
        boolean inEntryBlock = true;

        while (it.hasNext()) {
            Instruction insn = it.next();
            FlowType ft = insn.getFlowType();

            // Track entry-block register-save MOVs and first direct CALL for pass-through slots.
            if (inEntryBlock) {
                String mnem = insn.getMnemonicString().toUpperCase();
                if (mnem.startsWith("MOV")) {
                    for (Object io : insn.getInputObjects()) {
                        if (io instanceof Register) {
                            int slot = win64RegSlot(((Register) io).getName());
                            if (slot >= 0 && !info.writtenBeforeFirstCall.contains(slot)) {
                                info.readBeforeWriteSlots.add(slot);
                            }
                        }
                    }
                }
                if (ft.isCall() && !ft.isTerminal()) {
                    if (!ft.isComputed()) {
                        for (Address tgt : insn.getFlows()) {
                            if (tgt != null && !fn.getBody().contains(tgt)) {
                                Function cf = fnMgr.getFunctionAt(tgt);
                                if (cf != null && !cf.isExternal()) {
                                    info.firstDirectCall = cf;
                                }
                            }
                        }
                    }
                    inEntryBlock = false;
                } else if (ft.isJump() || ft.isTerminal()) {
                    inEntryBlock = false;
                }
            }

            if (ft.isCall() && !ft.isTerminal()) {
                info.hasCall = true;
            }
            for (Object ro : insn.getResultObjects()) {
                if (ro instanceof Register) {
                    String rname = ((Register) ro).getName();
                    int slot = win64RegSlot(rname);
                    if (slot >= 0) {
                        info.writtenParamSlots.add(slot);
                        if (inEntryBlock) info.writtenBeforeFirstCall.add(slot);
                    }
                    String ru = rname.toUpperCase();
                    if (ru.equals("RSP") || ru.equals("ESP")) {
                        info.adjustsStack = true;
                    }
                }
            }
            // In Ghidra, tail-call JMPs are classified as CALL_TERMINATOR (isCall && isTerminal)
            // or UNCONDITIONAL_JUMP (isJump && !isConditional && isTerminal).
            if ((ft.isJump() && !ft.isConditional()) || (ft.isCall() && ft.isTerminal())) {
                for (Address tgt : insn.getFlows()) {
                    if (tgt != null && !fn.getBody().contains(tgt)) {
                        Function tf = fnMgr.getFunctionAt(tgt);
                        if (tf != null && !tf.isExternal()) {
                            info.tailTarget = tf;
                        }
                    }
                }
            } else if (ft.isTerminal()) {
                // Check last 3 instructions before RET for explicit XMM0 write (e.g. XORPS/MOVSS/MOVSD/CVTSI2SS)
                for (Instruction p : new Instruction[]{prev1, prev2, prev3}) {
                    if (p == null) continue;
                    String m = p.getMnemonicString().toUpperCase();
                    if (p.getNumOperands() >= 1) {
                        Object[] op0 = p.getOpObjects(0);
                        if (op0.length == 1 && op0[0] != null && "XMM0".equalsIgnoreCase(op0[0].toString())) {
                            if (m.endsWith("SD") || m.endsWith("PD")) info.writesXmm0Double = true;
                            else if (m.endsWith("SS") || m.endsWith("PS") || m.equals("MOVD")) info.writesXmm0Float = true;
                        }
                    }
                }
            }
            prev3 = prev2;
            prev2 = prev1;
            prev1 = insn;
        }
        return info;
    }

    private static int extractProtoSlots(FunctionPrototype proto, TreeMap<Integer, SlotInfo> slots) {
        int maxSlot = -1;
        int numParams = proto.getNumParams();
        for (int i = 0; i < numParams; i++) {
            HighSymbol psym = proto.getParam(i);
            if (psym == null) continue;
            VariableStorage stor = psym.getStorage();
            DataType pdt = psym.getDataType();
            String[] mapped = mapDataType(pdt);

            int slotIdx = -1;
            SlotInfo info = new SlotInfo();
            info.kind = mapped[0];
            info.typeExpr = mapped[1];

            if (stor != null && stor.isRegisterStorage()) {
                Register reg = stor.getRegister();
                String rname = reg.getName();
                slotIdx = win64RegSlot(rname);
                if (slotIdx < 0) continue; // ignore non-ABI scratch/flag inputs
                if (isXmmReg(rname)) {
                    info.passMode = "reg_xmm";
                    info.kind = "float";
                    info.typeExpr = (pdt != null && pdt.getLength() == 8) ? "f64" : "f32";
                } else {
                    info.passMode = "reg_gpr";
                }
            } else if (stor != null && stor.isStackStorage()) {
                long soff = stor.getStackOffset();
                // Win64 stack args begin at [RSP+0x28] (slot 4) after 8B retaddr + 32B shadow space.
                if (soff >= 0x28 && ((soff - 0x28) % 8 == 0)) {
                    slotIdx = 4 + (int) ((soff - 0x28) / 8);
                    info.passMode = "stack";
                    info.stackOffset = soff;
                } else if (soff >= 0x20) {
                    slotIdx = 4 + (int) ((soff - 0x20) / 8);
                    info.passMode = "stack";
                    info.stackOffset = soff;
                } else {
                    continue;
                }
            } else {
                continue;
            }

            if (slotIdx >= 0 && slotIdx <= 24) {
                slots.put(slotIdx, info);
                if (slotIdx > maxSlot) maxSlot = slotIdx;
            }
        }
        return maxSlot;
    }

    private static String[] detectReturnFromAsmOrTail(
            Program prog,
            Function fn,
            AsmTailInfo asmInfo,
            DecompInterface ifc,
            ghidra.util.task.TaskMonitor monitor,
            int depth) {
        if (depth > 2) return null;
        AsmTailInfo info = (asmInfo != null) ? asmInfo : inspectAsm(prog, fn);
        if (info.writesXmm0Double) return new String[]{"float", "f64"};
        if (info.writesXmm0Float) return new String[]{"float", "f32"};

        if (info.tailTarget != null) {
            DecompileResults tres = ifc.decompileFunction(info.tailTarget, 15, monitor);
            if (tres != null && tres.decompileCompleted() && tres.getHighFunction() != null) {
                FunctionPrototype tproto = tres.getHighFunction().getFunctionPrototype();
                DataType rdt = tproto.getReturnType();
                VariableStorage rstor = tproto.getReturnStorage();
                if (rdt != null && !(rdt instanceof VoidDataType) && (rstor == null || !rstor.isVoidStorage())) {
                    if (rstor != null && rstor.isRegisterStorage() && isXmmReg(rstor.getRegister().getName())) {
                        return new String[]{"float", rdt.getLength() == 8 ? "f64" : "f32"};
                    }
                    String[] mapped = mapDataType(rdt);
                    return new String[]{"udt".equals(mapped[0]) ? "int" : mapped[0], mapped[1]};
                }
            }
            return detectReturnFromAsmOrTail(prog, info.tailTarget, null, ifc, monitor, depth + 1);
        }
        return null;
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException(
                "Usage: ExportDecompiledAbiOverlay.java <rva_list.txt> <out.overlay.json> [module_id]"
            );
        }
        File rvaFile = new File(args[0]);
        File outFile = new File(args[1]);
        String moduleId = (args.length >= 3 && !args[2].isEmpty()) ? args[2] : null;

        List<Long> targetRvas = loadTargetRvas(rvaFile);
        long imageBase = currentProgram.getImageBase().getOffset();
        Memory mem = currentProgram.getMemory();
        FunctionManager fnMgr = currentProgram.getFunctionManager();

        DecompInterface ifc = new DecompInterface();
        DecompileOptions opts = new DecompileOptions();
        ifc.setOptions(opts);
        ifc.setSimplificationStyle("decompile");
        if (!ifc.openProgram(currentProgram)) {
            throw new RuntimeException("Failed to open program in DecompInterface: " + ifc.getLastMessage());
        }

        int okCount = 0;
        int createdCount = 0;
        int failCount = 0;

        if (outFile.getParentFile() != null) {
            outFile.getParentFile().mkdirs();
        }

        try (BufferedWriter w = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(outFile), StandardCharsets.UTF_8))) {
            w.write("{\"schema\":\"civ6-symdb-overlay/1.0\"");
            if (moduleId != null) {
                w.write(",\"target\":{\"module_id\":");
                w.write(jsonEscape(moduleId));
                w.write("}");
            }
            w.write(",\"functions\":[");
            boolean firstFn = true;

            for (long rva : targetRvas) {
                if (monitor.isCancelled()) break;
                Address addr = currentProgram.getImageBase().add(rva);
                MemoryBlock blk = mem.getBlock(addr);
                if (blk == null || !blk.isExecute()) {
                    failCount++;
                    continue;
                }

                Function fn = fnMgr.getFunctionAt(addr);
                if (fn == null) {
                    // Disassemble and create missing leaf function so decompiler can analyze it.
                    disassemble(addr);
                    fn = createFunction(addr, null);
                    if (fn != null) createdCount++;
                }
                if (fn == null) {
                    failCount++;
                    continue;
                }

                DecompileResults res = ifc.decompileFunction(fn, 30, monitor);
                if (res == null || !res.decompileCompleted() || res.getHighFunction() == null) {
                    failCount++;
                    continue;
                }

                HighFunction hf = res.getHighFunction();
                FunctionPrototype proto = hf.getFunctionPrototype();
                AsmTailInfo asmInfo = inspectAsm(currentProgram, fn);

                // 1. Return type & register class
                DataType retDt = proto.getReturnType();
                VariableStorage retStor = proto.getReturnStorage();
                String retKind;
                String retType;
                if (retDt == null || retDt instanceof VoidDataType || (retStor != null && retStor.isVoidStorage())) {
                    String[] fallbackRet = detectReturnFromAsmOrTail(currentProgram, fn, asmInfo, ifc, monitor, 0);
                    if (fallbackRet != null) {
                        retKind = fallbackRet[0];
                        retType = fallbackRet[1];
                    } else {
                        retKind = "void";
                        retType = "void";
                    }
                } else if (retStor != null && retStor.isRegisterStorage() && isXmmReg(retStor.getRegister().getName())) {
                    retKind = "float";
                    retType = (retDt.getLength() == 8) ? "f64" : "f32";
                } else {
                    String[] mapped = mapDataType(retDt);
                    retKind = "udt".equals(mapped[0]) ? "int" : mapped[0];
                    retType = mapped[1];
                }

                // 2. Parameters mapped into ordered Win64 ABI slots
                TreeMap<Integer, SlotInfo> slots = new TreeMap<>();
                int maxSlot = extractProtoSlots(proto, slots);

                // 2b. For pure tail-call thunks (no CALLs), inherit unwritten forwarded slots from tailTarget.
                if (!asmInfo.hasCall && asmInfo.tailTarget != null) {
                    DecompileResults tres = ifc.decompileFunction(asmInfo.tailTarget, 15, monitor);
                    if (tres != null && tres.decompileCompleted() && tres.getHighFunction() != null) {
                        TreeMap<Integer, SlotInfo> tslots = new TreeMap<>();
                        extractProtoSlots(tres.getHighFunction().getFunctionPrototype(), tslots);
                        for (Map.Entry<Integer, SlotInfo> te : tslots.entrySet()) {
                            int s = te.getKey();
                            if (slots.containsKey(s)) continue;
                            if (s < 4 && !asmInfo.writtenParamSlots.contains(s)) {
                                slots.put(s, te.getValue());
                                if (s > maxSlot) maxSlot = s;
                            } else if (s >= 4 && !asmInfo.adjustsStack) {
                                slots.put(s, te.getValue());
                                if (s > maxSlot) maxSlot = s;
                            }
                        }
                    }
                }

                // 2c. For thin wrappers whose entry block calls a direct callee without writing
                //     lower ABI registers (or reads a register before writing it, e.g. `mov rdi, r9`),
                //     inherit those pass-through slots from the first direct callee.
                if (asmInfo.firstDirectCall != null) {
                    DecompileResults cres = ifc.decompileFunction(asmInfo.firstDirectCall, 15, monitor);
                    if (cres != null && cres.decompileCompleted() && cres.getHighFunction() != null) {
                        TreeMap<Integer, SlotInfo> cslots = new TreeMap<>();
                        extractProtoSlots(cres.getHighFunction().getFunctionPrototype(), cslots);
                        for (Map.Entry<Integer, SlotInfo> ce : cslots.entrySet()) {
                            int s = ce.getKey();
                            if (s < 4 && !slots.containsKey(s) && !asmInfo.writtenBeforeFirstCall.contains(s)) {
                                slots.put(s, ce.getValue());
                                if (s > maxSlot) maxSlot = s;
                            }
                        }
                    }
                }
                for (int s : asmInfo.readBeforeWriteSlots) {
                    if (s >= 0 && s < 4 && !slots.containsKey(s)) {
                        SlotInfo si = new SlotInfo();
                        si.kind = (s == 0) ? "ptr" : "int";
                        si.typeExpr = (s == 0) ? "ptr<unknown>" : "unknown";
                        si.passMode = "reg_gpr";
                        slots.put(s, si);
                        if (s > maxSlot) maxSlot = s;
                    }
                }

                // Fill any skipped lower register/stack slots (e.g. unused RCX when RDX is used).
                for (int s = 0; s <= maxSlot; s++) {
                    if (!slots.containsKey(s)) {
                        SlotInfo gap = new SlotInfo();
                        gap.kind = (s == 0) ? "ptr" : "int";
                        gap.typeExpr = (s == 0) ? "ptr<unknown>" : "unknown";
                        if (s < 4) {
                            gap.passMode = "reg_gpr";
                        } else {
                            gap.passMode = "stack";
                            gap.stackOffset = 0x28L + (long) (s - 4) * 8L;
                        }
                        slots.put(s, gap);
                    }
                }

                // Emit function ABI patch (do NOT touch name/named so existing verified/inferred names stay intact).
                if (!firstFn) w.write(',');
                firstFn = false;
                w.write("{\"rva\":");
                w.write(Long.toString(rva));
                w.write(",\"abi\":{\"cc\":\"win64\",\"this\":false,\"sret\":false,\"confidence\":\"inferred\",\"ret\":{\"kind\":");
                w.write(jsonEscape(retKind));
                w.write(",\"type\":");
                w.write(jsonEscape(retType));
                w.write("},\"params\":[");
                boolean firstP = true;
                for (Map.Entry<Integer, SlotInfo> pe : slots.entrySet()) {
                    SlotInfo si = pe.getValue();
                    if (!firstP) w.write(',');
                    firstP = false;
                    w.write("{\"role\":\"arg\",\"kind\":");
                    w.write(jsonEscape(si.kind));
                    w.write(",\"type\":");
                    w.write(jsonEscape(si.typeExpr));
                    if (si.passMode != null) {
                        w.write(",\"pass\":");
                        w.write(jsonEscape(si.passMode));
                    }
                    if (si.stackOffset != null && si.stackOffset >= 32) {
                        w.write(",\"stack_offset\":");
                        w.write(Long.toString(si.stackOffset));
                    }
                    w.write('}');
                }
                w.write("]}}");
                okCount++;
            }

            w.write("]}\n");
        } finally {
            ifc.dispose();
        }

        println(String.format(
            "ExportDecompiledAbiOverlay: wrote %s (targets=%d, decompiled=%d, created_leaves=%d, failed=%d)",
            outFile.getAbsolutePath(), targetRvas.size(), okCount, createdCount, failCount
        ));
    }
}
