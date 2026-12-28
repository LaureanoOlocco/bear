//Ghidra Headless Script: DecompileFunction.java
//Decompiles functions and outputs C-like pseudocode to stdout
//
//Usage:
//  analyzeHeadless <project_dir> <project_name> -import <binary> \
//    -postScript DecompileFunction.java [function_name|address|"all"]
//
//Arguments:
//  - No args or "all": Decompile all functions
//  - Function name (e.g., "main"): Decompile specific function by name
//  - Address (e.g., "0x401000"): Decompile function at address
//
//@category BEAR
//@author BEAR Project

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.address.Address;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

public class DecompileFunction extends GhidraScript {

    private DecompInterface decompiler;

    @Override
    public void run() throws Exception {
        // Initialize decompiler
        decompiler = new DecompInterface();
        try {
            decompiler.openProgram(currentProgram);
            emitResults();
        } finally {
            decompiler.dispose();
        }
    }

    private void emitResults() throws Exception {
        String[] args = getScriptArgs();
        String target = (args != null && args.length > 0) ? args[0].trim() : "all";

        FunctionManager fm = currentProgram.getFunctionManager();

        // Start JSON output
        StringBuilder json = new StringBuilder();
        json.append("===BEAR_JSON_START===\n");
        json.append("{\n");
        json.append("  \"binary\": \"").append(escapeJson(currentProgram.getExecutablePath())).append("\",\n");
        json.append("  \"format\": \"").append(escapeJson(currentProgram.getExecutableFormat())).append("\",\n");
        json.append("  \"functions\": [\n");

        if (target.equals("batch") && args.length > 1) {
            Map<String, Function> matches = resolveTargets(fm, args, 1);
            for (int i = 1; i < args.length && !monitor.isCancelled(); i++) {
                String item = args[i].trim();
                Function function = matches.get(item);
                if (i > 1) json.append(",\n");
                json.append(function == null
                        ? "{\"error\":\"Function not found\",\"target\":\"" + escapeJson(item) + "\"}"
                        : decompileFunction(function));
            }
        } else if (target.equalsIgnoreCase("all")) {
            // Keep one output buffer instead of a second full list and a joined copy.
            FunctionIterator functions = fm.getFunctions(true);
            boolean first = true;
            while (functions.hasNext() && !monitor.isCancelled()) {
                if (!first) json.append(",\n");
                json.append(decompileFunction(functions.next()));
                first = false;
            }
        } else {
            Function func = resolveTargets(fm, args, 0).get(target);
            if (func != null) {
                json.append(decompileFunction(func));
            } else {
                json.append("  ],\n");
                json.append("  \"error\": \"Function not found");
                if (isAddress(target)) json.append(" at address");
                json.append(": ").append(escapeJson(target)).append("\"\n");
                json.append("}\n");
                json.append("===BEAR_JSON_END===");
                println(json.toString());
                return;
            }
        }

        monitor.checkCancelled();
        json.append("\n  ]\n");
        json.append("}\n");
        json.append("===BEAR_JSON_END===");

        println(json.toString());
    }

    private boolean isAddress(String target) {
        return target.startsWith("0x") || target.startsWith("0X") || isHexString(target);
    }

    private Map<String, Function> resolveTargets(FunctionManager fm, String[] args, int first) throws Exception {
        Map<String, Function> matches = new HashMap<>();
        Set<String> names = new HashSet<>();
        for (int i = first; i < args.length; i++) {
            String target = args[i].trim();
            Address address = isAddress(target) ? parseAddr(target) : null;
            Function function = address == null ? null : fm.getFunctionContaining(address);
            if (function != null) {
                matches.put(target, function);
            } else if (!target.startsWith("0x") && !target.startsWith("0X")) {
                // Some real names (e.g. add0) also parse as bare hexadecimal.
                names.add(target);
            }
        }
        // Preserve the first match in address order with at most one scan per batch.
        if (!names.isEmpty()) {
            FunctionIterator functions = fm.getFunctions(true);
            while (!names.isEmpty() && functions.hasNext()) {
                monitor.checkCancelled();
                Function function = functions.next();
                String name = function.getName();
                if (names.remove(name)) matches.put(name, function);
            }
        }
        return matches;
    }

    private String decompileFunction(Function func) {
        DecompileResults results = decompiler.decompileFunction(func, 60, monitor);

        StringBuilder sb = new StringBuilder();
        sb.append("    {\n");
        sb.append("      \"name\": \"").append(escapeJson(func.getName())).append("\",\n");
        sb.append("      \"address\": \"").append(func.getEntryPoint().toString()).append("\",\n");

        if (results == null || !results.decompileCompleted()) {
            sb.append("      \"error\": \"Decompilation failed or timed out\"\n");
            sb.append("    }");
            return sb.toString();
        }

        if (results.getDecompiledFunction() == null) {
            sb.append("      \"error\": \"No decompiled function available\"\n");
            sb.append("    }");
            return sb.toString();
        }

        String signature = results.getDecompiledFunction().getSignature();
        String code = results.getDecompiledFunction().getC();

        sb.append("      \"signature\": \"").append(escapeJson(signature != null ? signature : "")).append("\",\n");
        sb.append("      \"code\": \"").append(escapeJson(code != null ? code : "")).append("\"\n");
        sb.append("    }");

        return sb.toString();
    }

    private Address parseAddr(String addrStr) {
        try {
            if (addrStr.startsWith("0x") || addrStr.startsWith("0X")) {
                addrStr = addrStr.substring(2);
            }
            return currentProgram.getAddressFactory().getAddress(addrStr);
        } catch (Exception e) {
            return null;
        }
    }

    private boolean isHexString(String s) {
        if (s == null || s.isEmpty()) return false;
        for (char c : s.toCharArray()) {
            if (!Character.isDigit(c) && "abcdefABCDEF".indexOf(c) == -1) {
                return false;
            }
        }
        return true;
    }

    private String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\")
                .replace("\"", "\\\"")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace("\t", "\\t");
    }
}
