// Exports Windows function call-graph (callees[]), distinctive 32-bit immediate constants (imm32[]),
// and /GR- (non-RTTI) vtable candidates from an analyzed Ghidra project for cross-compiler matching.
//
// Usage via analyzeHeadless:
//   -scriptPath tools/ghidra -postScript ExportWinFeatures.java <output.features.json>
//
//@category SymDB

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.OperandType;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileOutputStream;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class ExportWinFeatures extends GhidraScript {

    private static boolean isDistinctiveImm32(long v) {
        if (v < 0x10000L || v > 0xFFFF0000L) return false;
        if ((v & (v - 1L)) == 0L) return false;
        if (((v + 1L) & v) == 0L) return false;
        if (v == 0x3F800000L || v == 0xBF800000L || v == 0x40000000L || v == 0x7F800000L) return false;
        if (v == 0x80000000L || v == 0x7FFFFFFFL || v == 0xDEADBEEFL || v == 0xCCCCCCCCL) return false;
        int pop = Long.bitCount(v);
        return pop >= 6 && pop <= 26;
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
            throw new IllegalArgumentException("Usage: ExportWinFeatures.java <output.features.json>");
        }
        File outFile = new File(args[0]);
        if (outFile.getParentFile() != null) {
            outFile.getParentFile().mkdirs();
        }

        long imageBase = currentProgram.getImageBase().getOffset();
        Memory mem = currentProgram.getMemory();
        Listing listing = currentProgram.getListing();
        FunctionManager fnMgr = currentProgram.getFunctionManager();

        int fnCount = 0;
        long totalEdges = 0;
        long totalImms = 0;

        // Track all .rdata xrefs (for clean vtable boundaries) and constructor LEA-referenced .rdata candidates.
        TreeSet<Long> allRdataXrefs = new TreeSet<>();
        TreeSet<Long> vtblCandidates = new TreeSet<>();
        HashSet<Long> knownFuncRvas = new HashSet<>();

        FunctionIterator preFit = fnMgr.getFunctions(true);
        while (preFit.hasNext()) {
            Function f = preFit.next();
            if (!f.isExternal() && isExec(mem, f.getEntryPoint())) {
                long rva = f.getEntryPoint().getOffset() - imageBase;
                if (rva > 0) knownFuncRvas.add(rva);
            }
        }

        try (BufferedWriter w = new BufferedWriter(
                new OutputStreamWriter(new FileOutputStream(outFile), StandardCharsets.UTF_8))) {
            w.write("{\"functions\":[");
            boolean firstFn = true;

            FunctionIterator fit = fnMgr.getFunctions(true);
            while (fit.hasNext()) {
                if (monitor.isCancelled()) break;
                Function f = fit.next();
                if (f.isExternal()) continue;
                Address entry = f.getEntryPoint();
                if (!isExec(mem, entry)) continue;
                long fnRva = entry.getOffset() - imageBase;
                if (fnRva <= 0) continue;

                List<Long> callees = new ArrayList<>();
                HashSet<Long> seenCallees = new HashSet<>();
                TreeSet<Long> imms = new TreeSet<>();

                // Sliding window variables removed (direct LEA -> .rdata -> knownFuncRvas check).

                InstructionIterator iit = listing.getInstructions(f.getBody(), true);
                while (iit.hasNext()) {
                    Instruction insn = iit.next();
                    FlowType flow = insn.getFlowType();
                    if (flow.isCall() || flow.isJump()) {
                        for (Address flowAddr : insn.getFlows()) {
                            if (flowAddr == null || !isExec(mem, flowAddr)) continue;
                            if (flow.isJump() && f.getBody().contains(flowAddr)) continue;
                            Function callee = fnMgr.getFunctionAt(flowAddr);
                            if (callee != null && !callee.isExternal()) {
                                long cRva = callee.getEntryPoint().getOffset() - imageBase;
                                if (cRva > 0 && cRva != fnRva && seenCallees.add(cRva)) {
                                    callees.add(cRva);
                                }
                            }
                        }
                    }

                    String mnem = insn.getMnemonicString();
                    for (Reference ref : insn.getReferencesFrom()) {
                        if (ref.isMemoryReference() && !ref.getReferenceType().isFlow()) {
                            Address to = ref.getToAddress();
                            if (isReadNonExec(mem, to)) {
                                long rdataRva = to.getOffset() - imageBase;
                                if (rdataRva > 0) {
                                    allRdataXrefs.add(rdataRva);
                                    if ("LEA".equals(mnem) && (rdataRva & 7L) == 0L) {
                                        vtblCandidates.add(rdataRva);
                                    }
                                }
                            }
                        }
                    }

                    int numOps = insn.getNumOperands();
                    for (int op = 0; op < numOps; op++) {
                        Scalar sc = insn.getScalar(op);
                        if (sc != null && sc.bitLength() >= 32) {
                            long val = sc.getUnsignedValue();
                            if (val >= 0L && val <= 0xFFFFFFFFL && isDistinctiveImm32(val)) {
                                imms.add(val);
                            }
                        }
                    }
                }

                if (callees.isEmpty() && imms.isEmpty()) continue;

                fnCount++;
                totalEdges += callees.size();
                totalImms += imms.size();

                if (!firstFn) w.write(',');
                firstFn = false;
                w.write("{\"rva\":");
                w.write(Long.toString(fnRva));
                if (!callees.isEmpty()) {
                    w.write(",\"callees\":[");
                    for (int i = 0; i < callees.size(); i++) {
                        if (i > 0) w.write(',');
                        w.write(Long.toString(callees.get(i)));
                    }
                    w.write(']');
                }
                if (!imms.isEmpty()) {
                    w.write(",\"imm32\":[");
                    boolean firstImm = true;
                    for (long imm : imms) {
                        if (!firstImm) w.write(',');
                        firstImm = false;
                        w.write(Long.toString(imm));
                    }
                    w.write(']');
                }
                w.write('}');
            }
            w.write("],\"vtables\":[");

            // Export /GR- vtable candidates with exact slot lists bounded by .rdata xrefs and executable targets.
            int vtblCount = 0;
            long totalSlots = 0;
            boolean firstVt = true;
            for (long candRva : vtblCandidates) {
                Address baseAddr = currentProgram.getImageBase().add(candRva);
                if (!isReadNonExec(mem, baseAddr)) continue;
                List<Long> slots = new ArrayList<>();
                for (int i = 0; i < 512; i++) {
                    long slotRva = candRva + (long) i * 8L;
                    if (i > 0 && allRdataXrefs.contains(slotRva)) break;
                    Address sAddr = currentProgram.getImageBase().add(slotRva);
                    if (!isReadNonExec(mem, sAddr)) break;
                    long ptrVal;
                    try {
                        ptrVal = mem.getLong(sAddr);
                    } catch (Exception e) {
                        break;
                    }
                    long tgtRva = ptrVal - imageBase;
                    if (tgtRva <= 0) break;
                    Address tgtAddr = currentProgram.getImageBase().add(tgtRva);
                    if (!isExec(mem, tgtAddr)) break;
                    // Reject targets landing in the interior of a known function (not at its entry).
                    Function containing = fnMgr.getFunctionContaining(tgtAddr);
                    if (containing != null && !containing.getEntryPoint().equals(tgtAddr)) break;
                    slots.add(tgtRva);
                }
                if (slots.isEmpty()) continue;
                // Require at least 1 known function entry OR >= 2 valid executable slots.
                boolean hasKnown = false;
                for (long sRva : slots) {
                    if (knownFuncRvas.contains(sRva)) { hasKnown = true; break; }
                }
                if (!hasKnown && slots.size() < 2) continue;

                vtblCount++;
                totalSlots += slots.size();
                if (!firstVt) w.write(',');
                firstVt = false;
                w.write("{\"rva\":");
                w.write(Long.toString(candRva));
                w.write(",\"slots\":[");
                for (int i = 0; i < slots.size(); i++) {
                    if (i > 0) w.write(',');
                    w.write(Long.toString(slots.get(i)));
                }
                w.write("]}");
            }
            w.write("]}\n");

            println(String.format(
                "ExportWinFeatures: wrote %s (funcs=%d, call_edges=%d, imm32=%d, vtables=%d, vtbl_slots=%d)",
                outFile.getAbsolutePath(), fnCount, totalEdges, totalImms, vtblCount, totalSlots
            ));
        }
    }
}
