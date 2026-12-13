import java.io.*;
import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.regex.*;

/**
 * Local Linux Hardware Q&A Assistant (single file, no dependencies).
 *
 * Run:   java HardwareAssistant.java            (offline deterministic mode)
 *        LLM_URL=http://localhost:11434 LLM_MODEL=llama3.1 java HardwareAssistant.java   (local Ollama)
 *
 * Design:
 *   Question -> Router (picks TOOL NAMES, never shell strings) -> SafeExecutor (allow-list, no shell)
 *            -> Parsers (raw text -> structured Map) -> Answerer (grounded only on structured facts)
 */
public class HardwareAssistant {

    // ------------------------------------------------------------------ 1. TOOL REGISTRY (allow-list)
    /** Each tool maps to a FIXED argv. The model can only choose a tool name, never supply arguments. */
    static final boolean IS_WIN = System.getProperty("os.name").toLowerCase().startsWith("windows");

    enum Tool {
        CPU(false, "lscpu"),
        MEMORY(false, "free", "-b"),
        DISKS(false, "lsblk", "-J", "-b", "-o", "NAME,SIZE,TYPE,MOUNTPOINT,MODEL,ROTA,TRAN"),
        PCI(false, "lspci"),
        DMI_MEMORY(true, "dmidecode", "-t", "memory"),   // needs root
        BATTERY(false),                                    // pure file reads from /sys
        OS(false),                                         // pure file reads from /etc, /proc

        // ---- Windows backend: FIXED read-only PowerShell queries (no user input is ever put in a script).
        // Every script prints one record per line, fields separated by '|'.
        WIN_CPU("Get-CimInstance Win32_Processor | ForEach-Object { ($_.Name,$_.NumberOfCores,$_.NumberOfLogicalProcessors,$_.MaxClockSpeed) -join '|' }"),
        WIN_MEMORY("Get-CimInstance Win32_OperatingSystem | ForEach-Object { ($_.TotalVisibleMemorySize,$_.FreePhysicalMemory) -join '|' }"),
        WIN_MEM_ARRAY("Get-CimInstance Win32_PhysicalMemoryArray | ForEach-Object { ($_.MemoryDevices,$_.MaxCapacity) -join '|' }"),
        WIN_MEM_MODULES("Get-CimInstance Win32_PhysicalMemory | ForEach-Object { ($_.Capacity,$_.DeviceLocator,$_.Speed,$_.SMBIOSMemoryType) -join '|' }"),
        WIN_DISKS("Get-PhysicalDisk | ForEach-Object { ($_.FriendlyName,$_.Size,$_.MediaType,$_.BusType) -join '|' }"),
        WIN_GPU("Get-CimInstance Win32_VideoController | ForEach-Object { $_.Name }"),
        WIN_OS("Get-CimInstance Win32_OperatingSystem | ForEach-Object { ($_.Caption,$_.Version,$_.OSArchitecture) -join '|' }"),
        WIN_BATTERY("Get-CimInstance Win32_Battery | ForEach-Object { ($_.EstimatedChargeRemaining,$_.BatteryStatus) -join '|' }");

        final boolean needsRoot;
        final List<String> argv;
        final String ps;                                   // non-null for Windows tools
        Tool(boolean needsRoot, String... argv) { this.needsRoot = needsRoot; this.argv = List.of(argv); this.ps = null; }
        Tool(String ps) { this.needsRoot = false; this.argv = List.of("powershell"); this.ps = ps; }
    }

    /** Absolute binary locations we are willing to execute (also blocks PATH hijacking). */
    private static final List<String> BIN_DIRS = List.of("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/");

    // ------------------------------------------------------------------ 2. SAFE EXECUTOR
    static class Result {
        final boolean ok; final String out; final String error;
        Result(boolean ok, String out, String error) { this.ok = ok; this.out = out; this.error = error; }
        static Result fail(String e) { return new Result(false, "", e); }
    }

    static class SafeExecutor {
        Result run(Tool tool) {
            try {
                if (tool.argv.isEmpty()) return Result.fail("virtual tool");
                if (tool.ps != null) return runPowerShell(tool);
                String bin = resolve(tool.argv.get(0));
                if (bin == null) return Result.fail("'" + tool.argv.get(0) + "' is not installed");
                List<String> cmd = new ArrayList<>();
                if (tool.needsRoot && !isRoot()) {
                    // Strategy A: scoped, non-interactive sudo (-n never prompts). Only works if the
                    // admin whitelisted exactly this binary in /etc/sudoers.d/hw-assistant.
                    String sudo = resolve("sudo");
                    if (sudo == null) return Result.fail("root required and sudo is unavailable");
                    cmd.addAll(List.of(sudo, "-n"));
                }
                cmd.add(bin);
                cmd.addAll(tool.argv.subList(1, tool.argv.size()));
                // ProcessBuilder = execve(), no /bin/sh, so ';', '&&', '|' have no meaning.
                ProcessBuilder pb = new ProcessBuilder(cmd).redirectErrorStream(false);
                pb.environment().keySet().retainAll(Set.of());      // empty env
                pb.environment().put("LC_ALL", "C");                // stable, parseable output
                pb.environment().put("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
                Process p = pb.start();
                p.getOutputStream().close();
                String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                if (!p.waitFor(5, TimeUnit.SECONDS)) { p.destroyForcibly(); return Result.fail("timed out"); }
                if (p.exitValue() != 0) {
                    String err = new String(p.getErrorStream().readAllBytes(), StandardCharsets.UTF_8).trim();
                    return Result.fail(err.isEmpty() ? "exit " + p.exitValue() : err);
                }
                return new Result(true, out, "");
            } catch (Exception e) {
                return Result.fail(e.getMessage());
            }
        }
        /** Windows: run a fixed script via -EncodedCommand (base64), so there is no quoting/injection surface. */
        private Result runPowerShell(Tool tool) throws Exception {
            String root = Optional.ofNullable(System.getenv("SystemRoot")).orElse("C:\\Windows");
            Path ps = Paths.get(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
            if (!Files.isExecutable(ps)) return Result.fail("PowerShell not found");
            String b64 = Base64.getEncoder().encodeToString(tool.ps.getBytes(StandardCharsets.UTF_16LE));
            ProcessBuilder pb = new ProcessBuilder(ps.toString(), "-NoProfile", "-NonInteractive", "-EncodedCommand", b64);
            Process p = pb.start();
            p.getOutputStream().close();
            String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            if (!p.waitFor(20, TimeUnit.SECONDS)) { p.destroyForcibly(); return Result.fail("timed out"); }
            if (p.exitValue() != 0) {
                String err = new String(p.getErrorStream().readAllBytes(), StandardCharsets.UTF_8).trim();
                return Result.fail(err.isEmpty() ? "exit " + p.exitValue() : err.split("\n")[0]);
            }
            return new Result(true, out.trim(), "");
        }
        private String resolve(String name) {
            for (String d : BIN_DIRS) { Path p = Paths.get(d + name); if (Files.isExecutable(p)) return p.toString(); }
            return null;
        }
        private boolean isRoot() { return "root".equals(System.getProperty("user.name")); }
    }

    // ------------------------------------------------------------------ 3. PARSERS (raw text -> structured data)
    static class Parsers {
        static Map<String, String> keyValue(String text) {
            Map<String, String> m = new LinkedHashMap<>();
            for (String line : text.split("\n")) {
                int i = line.indexOf(':');
                if (i > 0) m.putIfAbsent(line.substring(0, i).trim(), line.substring(i + 1).trim());
            }
            return m;
        }

        /** free -b : Mem row -> bytes. */
        static Map<String, Long> free(String text) {
            Map<String, Long> m = new LinkedHashMap<>();
            for (String line : text.split("\n")) {
                String[] t = line.trim().split("\\s+");
                if (t.length >= 4 && (t[0].equals("Mem:") || t[0].equals("Swap:"))) {
                    String k = t[0].replace(":", "").toLowerCase();
                    m.put(k + "_total", Long.parseLong(t[1]));
                    m.put(k + "_used", Long.parseLong(t[2]));
                    if (t.length >= 7 && k.equals("mem")) m.put("mem_available", Long.parseLong(t[6]));
                }
            }
            return m;
        }

        /** dmidecode -t memory -> {slots, populated, maxCapacityBytes, modules[]}. */
        static Map<String, Object> dmiMemory(String text) {
            Map<String, Object> r = new LinkedHashMap<>();
            List<Map<String, String>> modules = new ArrayList<>();
            for (String block : text.split("\n\n")) {
                if (block.contains("Physical Memory Array")) {
                    Map<String, String> kv = keyValue(block);
                    r.put("max_capacity_bytes", parseSize(kv.get("Maximum Capacity")));
                    String dev = kv.get("Number Of Devices");
                    if (dev != null && dev.matches("\\d+")) r.put("slots", Integer.parseInt(dev));
                } else if (block.contains("Memory Device") && !block.contains("Memory Device Mapped")) {
                    modules.add(keyValue(block));
                }
            }
            int populated = 0; List<Map<String, Object>> mods = new ArrayList<>();
            for (Map<String, String> m : modules) {
                Long size = parseSize(m.get("Size"));
                if (size != null && size > 0) populated++;
                Map<String, Object> mm = new LinkedHashMap<>();
                mm.put("locator", m.get("Locator")); mm.put("size_bytes", size == null ? 0L : size);
                mm.put("type", m.get("Type")); mm.put("speed", m.get("Speed"));
                mods.add(mm);
            }
            if (!r.containsKey("slots") && !modules.isEmpty()) r.put("slots", modules.size());
            r.put("populated", populated); r.put("modules", mods);
            return r;
        }

        static Long parseSize(String s) {
            if (s == null) return null;
            Matcher m = Pattern.compile("(\\d+(?:\\.\\d+)?)\\s*(TB|GB|MB|kB|KB)", Pattern.CASE_INSENSITIVE).matcher(s);
            if (!m.find()) return null;
            double v = Double.parseDouble(m.group(1));
            return switch (m.group(2).toUpperCase()) {
                case "TB" -> (long) (v * (1L << 40)); case "GB" -> (long) (v * (1L << 30));
                case "MB" -> (long) (v * (1L << 20)); default -> (long) (v * 1024);
            };
        }

        /** lsblk -J (tiny JSON reader tailored to its flat-ish output). */
        static List<Map<String, String>> lsblk(String json) {
            List<Map<String, String>> disks = new ArrayList<>();
            Matcher obj = Pattern.compile("\\{[^{}]*\\}").matcher(json);   // leaf objects
            while (obj.find()) {
                Map<String, String> m = new LinkedHashMap<>();
                Matcher kv = Pattern.compile("\"(\\w+)\"\\s*:\\s*(null|\"([^\"]*)\"|true|false|\\d+)").matcher(obj.group());
                while (kv.find()) m.put(kv.group(1), kv.group(3) != null ? kv.group(3) : kv.group(2));
                String n = m.getOrDefault("name", "");
                boolean pseudo = n.startsWith("zram") || n.startsWith("loop") || n.startsWith("ram");
                if ("disk".equals(m.get("type")) && !pseudo && !"0".equals(m.get("size"))) disks.add(m);
            }
            return disks;
        }

        static List<String> pciGpus(String text) {
            List<String> g = new ArrayList<>();
            for (String l : text.split("\n"))
                if (l.matches("(?i).*(VGA compatible controller|3D controller|Display controller).*"))
                    g.add(l.replaceFirst("^\\S+\\s+", "").replaceFirst("^[^:]+:\\s*", "").trim());
            return g;
        }
    }

    // ------------------------------------------------------------------ 3b. WINDOWS PARSERS
    /** Convert '|' separated PowerShell output into the SAME structures the Linux parsers return. */
    static class WinParsers {
        static List<String[]> rows(String text) {
            List<String[]> r = new ArrayList<>();
            for (String l : text.split("\\r?\\n")) if (!l.isBlank()) r.add(l.trim().split("\\|", -1));
            return r;
        }
        static long num(String[] f, int i) { try { return Long.parseLong(f[i].trim()); } catch (Exception e) { return 0; } }

        static Map<String, String> cpu(String text) {
            List<String[]> r = rows(text); if (r.isEmpty()) return null;
            String[] f = r.get(0); long cores = num(f, 1), logical = num(f, 2);
            Map<String, String> m = new LinkedHashMap<>();
            m.put("Model name", f[0].trim()); m.put("Core(s) per socket", String.valueOf(cores)); m.put("CPU(s)", String.valueOf(logical));
            m.put("Thread(s) per core", cores == 0 ? "?" : String.valueOf(logical / cores));
            m.put("CPU max MHz", String.valueOf(num(f, 3))); m.put("Architecture", System.getProperty("os.arch"));
            return m;
        }
        static Map<String, Long> memory(String text) {
            List<String[]> r = rows(text); if (r.isEmpty()) return null;
            long total = num(r.get(0), 0) * 1024, free = num(r.get(0), 1) * 1024;     // values are in KB
            Map<String, Long> m = new LinkedHashMap<>();
            m.put("mem_total", total); m.put("mem_available", free); m.put("mem_used", total - free);
            return m;
        }
        static String ddr(long code) {
            return switch ((int) code) { case 20 -> "DDR"; case 21 -> "DDR2"; case 24 -> "DDR3"; case 26 -> "DDR4"; case 34 -> "DDR5";
                case 29 -> "LPDDR3"; case 30 -> "LPDDR4"; case 35 -> "LPDDR5"; default -> "unknown"; };
        }
        static Map<String, Object> dmi(String arrayText, String modulesText) {
            List<String[]> arr = rows(arrayText); if (arr.isEmpty()) return null;
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("slots", (int) num(arr.get(0), 0));
            r.put("max_capacity_bytes", num(arr.get(0), 1) * 1024);                  // MaxCapacity is in KB
            List<Map<String, Object>> mods = new ArrayList<>(); int populated = 0;
            for (String[] f : rows(modulesText)) {
                Map<String, Object> mm = new LinkedHashMap<>();
                long cap = num(f, 0); if (cap > 0) populated++;
                mm.put("size_bytes", cap); mm.put("locator", f.length > 1 ? f[1].trim() : "?");
                mm.put("speed", f.length > 2 ? f[2].trim() : "?"); mm.put("type", ddr(num(f, 3)));
                mods.add(mm);
            }
            r.put("populated", populated); r.put("modules", mods);
            return r;
        }
        static List<Map<String, String>> disks(String text) {
            List<Map<String, String>> out = new ArrayList<>();
            for (String[] f : rows(text)) {
                Map<String, String> m = new LinkedHashMap<>();
                String media = f.length > 2 ? f[2].trim() : "", bus = f.length > 3 ? f[3].trim().toLowerCase() : "";
                m.put("name", f[0].trim()); m.put("model", f[0].trim()); m.put("size", String.valueOf(num(f, 1)));
                m.put("tran", bus);                                                  // nvme / sata / usb ...
                m.put("rota", media.equalsIgnoreCase("SSD") ? "0" : media.equalsIgnoreCase("HDD") ? "1" : bus.equals("nvme") ? "0" : "?");
                out.add(m);
            }
            return out;
        }
        static Map<String, String> os(String text) {
            List<String[]> r = rows(text); if (r.isEmpty()) return null;
            Map<String, String> m = new LinkedHashMap<>();
            m.put("name", r.get(0)[0].trim()); m.put("kernel", "version " + r.get(0)[1].trim()); return m;
        }
        static Map<String, String> battery(String text) {
            List<String[]> r = rows(text); if (r.isEmpty()) return null;
            Map<String, String> m = new LinkedHashMap<>();
            m.put("capacity", r.get(0)[0].trim());
            m.put("status", switch ((int) num(r.get(0), 1)) { case 1 -> "Discharging"; case 2 -> "Charging / on AC"; case 3 -> "Fully charged"; default -> "unknown"; });
            return m;
        }
    }

    // ------------------------------------------------------------------ 4. HARDWARE FACTS (collect + normalise)
    static class Facts {
        final SafeExecutor exec = new SafeExecutor();
        final Map<Tool, Object> cache = new EnumMap<>(Tool.class);
        final Map<Tool, String> errors = new EnumMap<>(Tool.class);

        Object get(Tool t) {
            if (cache.containsKey(t)) return cache.get(t);
            Object v = null;
            if (IS_WIN) v = getWindows(t); else switch (t) {
                case CPU -> { Result r = exec.run(t); if (r.ok) v = Parsers.keyValue(r.out); else errors.put(t, r.error); }
                case MEMORY -> { Result r = exec.run(t); if (r.ok) v = Parsers.free(r.out); else errors.put(t, r.error); }
                case DISKS -> { Result r = exec.run(t); if (r.ok) v = Parsers.lsblk(r.out); else errors.put(t, r.error); }
                case PCI -> { Result r = exec.run(t); if (r.ok) v = Parsers.pciGpus(r.out); else errors.put(t, r.error); }
                case DMI_MEMORY -> { Result r = exec.run(t); if (r.ok) v = Parsers.dmiMemory(r.out); else errors.put(t, r.error); }
                case BATTERY -> v = battery();
                case OS -> v = osInfo();
                default -> { }
            }
            cache.put(t, v);
            return v;
        }
        private Object getWindows(Tool t) {
            switch (t) {
                case CPU: { Result r = exec.run(Tool.WIN_CPU); if (r.ok) return WinParsers.cpu(r.out); errors.put(t, r.error); return null; }
                case MEMORY: { Result r = exec.run(Tool.WIN_MEMORY); if (r.ok) return WinParsers.memory(r.out); errors.put(t, r.error); return null; }
                case DMI_MEMORY: {
                    Result a = exec.run(Tool.WIN_MEM_ARRAY), m = exec.run(Tool.WIN_MEM_MODULES);
                    if (a.ok && m.ok) return WinParsers.dmi(a.out, m.out);
                    errors.put(t, a.ok ? m.error : a.error); return null;
                }
                case DISKS: { Result r = exec.run(Tool.WIN_DISKS); if (r.ok) return WinParsers.disks(r.out); errors.put(t, r.error); return null; }
                case PCI: { Result r = exec.run(Tool.WIN_GPU); if (r.ok) return Arrays.stream(r.out.split("\\r?\\n")).map(String::trim).filter(x -> !x.isEmpty()).toList(); errors.put(t, r.error); return null; }
                case OS: { Result r = exec.run(Tool.WIN_OS); if (r.ok) return WinParsers.os(r.out); errors.put(t, r.error); return null; }
                case BATTERY: { Result r = exec.run(Tool.WIN_BATTERY); if (r.ok) return WinParsers.battery(r.out); errors.put(t, r.error); return null; }
                default: return null;
            }
        }
        String err(Tool t) { return errors.getOrDefault(t, "unavailable"); }

        private Map<String, String> battery() {
            try (var s = Files.list(Paths.get("/sys/class/power_supply"))) {
                for (Path p : (Iterable<Path>) s::iterator) {
                    if (read(p.resolve("type")).equals("Battery")) {
                        Map<String, String> m = new LinkedHashMap<>();
                        for (String k : List.of("capacity", "status", "technology", "cycle_count", "manufacturer", "model_name"))
                            { String v = read(p.resolve(k)); if (!v.isEmpty()) m.put(k, v); }
                        return m;
                    }
                }
            } catch (IOException ignored) { }
            return null;
        }
        private Map<String, String> osInfo() {
            Map<String, String> m = new LinkedHashMap<>();
            for (String l : read(Paths.get("/etc/os-release")).split("\n")) {
                Matcher x = Pattern.compile("^(PRETTY_NAME)=\"?(.*?)\"?$").matcher(l);
                if (x.find()) m.put("name", x.group(2));
            }
            m.put("kernel", read(Paths.get("/proc/sys/kernel/osrelease")));
            return m;
        }
        private static String read(Path p) { try { return Files.readString(p).trim(); } catch (IOException e) { return ""; } }
    }

    // ------------------------------------------------------------------ 5. ROUTER (question -> tool names)
    enum Topic { RAM, RAM_UPGRADE, CPU, STORAGE, GPU, OS, BATTERY, UNKNOWN }

    static class Router {
        Topic last = Topic.UNKNOWN;               // conversation memory for follow-ups

        Topic route(String q) {
            String s = q.toLowerCase();
            Topic t = Topic.UNKNOWN;
            if (has(s, "upgrade", "add more", "expand", "free slot", "slots", "max") && has(s, "ram", "memory", "slot", "stick", "more"))
                t = Topic.RAM_UPGRADE;
            else if (has(s, "ram", "memory")) t = Topic.RAM;
            else if (has(s, "cpu", "processor", "core", "thread", "clock")) t = Topic.CPU;
            else if (has(s, "ssd", "nvme", "hdd", "disk", "storage", "drive", "sata")) t = Topic.STORAGE;
            else if (has(s, "gpu", "graphics", "video card", "nvidia", "radeon", "intel graphics")) t = Topic.GPU;
            else if (has(s, "os ", "windows", "distro", "kernel", "linux version", "operating system", "ubuntu", "fedora")) t = Topic.OS;
            else if (has(s, "battery", "charge", "power")) t = Topic.BATTERY;
            // Follow-up handling: "and what about it?" / "how about the upgrade?" reuse the last topic.
            if (t == Topic.UNKNOWN && last != Topic.UNKNOWN && has(s, "it", "that", "more", "what about", "and ", "how about"))
                t = last;
            if (t == Topic.RAM && last == Topic.RAM_UPGRADE && has(s, "can i", "more")) t = Topic.RAM_UPGRADE;
            if (t != Topic.UNKNOWN) last = t;
            return t;
        }
        private static boolean has(String s, String... words) { for (String w : words) if (s.contains(w)) return true; return false; }

        static List<Tool> toolsFor(Topic t) {
            return switch (t) {
                case RAM -> List.of(Tool.MEMORY);
                case RAM_UPGRADE -> List.of(Tool.MEMORY, Tool.DMI_MEMORY);
                case CPU -> List.of(Tool.CPU);
                case STORAGE -> List.of(Tool.DISKS);
                case GPU -> List.of(Tool.PCI);
                case OS -> List.of(Tool.OS);
                case BATTERY -> List.of(Tool.BATTERY);
                default -> List.of();
            };
        }
    }

    // ------------------------------------------------------------------ 6. ANSWERER (grounded; says "I don't know")
    static class Answerer {
        final Facts f;
        Answerer(Facts f) { this.f = f; }

        @SuppressWarnings("unchecked")
        String answer(Topic t) {
            switch (t) {
                case RAM: {
                    Map<String, Long> m = (Map<String, Long>) f.get(Tool.MEMORY);
                    if (m == null) return unknown("memory", Tool.MEMORY);
                    return String.format("You have %s of RAM (%s currently available, %s in use).%s",
                            gb(m.get("mem_total")), gb(m.getOrDefault("mem_available", 0L)), gb(m.get("mem_used")),
                            m.getOrDefault("swap_total", 0L) > 0 ? " Swap: " + gb(m.get("swap_total")) + "." : "");
                }
                case RAM_UPGRADE: {
                    Map<String, Long> mem = (Map<String, Long>) f.get(Tool.MEMORY);
                    Map<String, Object> dmi = (Map<String, Object>) f.get(Tool.DMI_MEMORY);
                    String installed = mem == null ? "an unknown amount" : "about " + gb(mem.get("mem_total"));
                    if (dmi == null) {
                        return "I can see " + installed + " of RAM, but I can't tell whether you can add more. Slot count and the "
                                + "board's maximum come from DMI tables that need root (" + f.err(Tool.DMI_MEMORY) + "). "
                                + "Run with sudo for dmidecode, or allow it via /etc/sudoers.d/hw-assistant. I won't guess.";
                    }
                    int slots = (int) dmi.getOrDefault("slots", 0), used = (int) dmi.getOrDefault("populated", 0);
                    Long max = (Long) dmi.get("max_capacity_bytes");
                    long installedBytes = ((List<Map<String, Object>>) dmi.get("modules")).stream().mapToLong(x -> (Long) x.get("size_bytes")).sum();
                    StringBuilder sb = new StringBuilder(String.format("You have %s in %d of %d slots.", gb(installedBytes), used, slots));
                    if (max == null || max == 0) sb.append(" The firmware doesn't report a maximum capacity, so I can't say how much more is supported.");
                    else if (used >= slots) sb.append(String.format(" All slots are full; to go higher (board max %s) you'd replace modules with larger ones.", gb(max)));
                    else sb.append(String.format(" The board supports up to %s, so you can add up to %s across the %d free slot(s).",
                            gb(max), gb(Math.max(0, max - installedBytes)), slots - used));
                    sb.append(" Note: firmware-reported maximums are sometimes conservative; check the laptop's spec sheet before buying.");
                    return sb.toString();
                }
                case CPU: {
                    Map<String, String> m = (Map<String, String>) f.get(Tool.CPU);
                    if (m == null) return unknown("CPU", Tool.CPU);
                    return String.format("CPU: %s. %s logical CPU(s), %s thread(s) per core, %s core(s) per socket%s. Architecture: %s.",
                            m.getOrDefault("Model name", "unknown model"), m.getOrDefault("CPU(s)", "?"),
                            m.getOrDefault("Thread(s) per core", "?"), m.getOrDefault("Core(s) per socket", "?"),
                            m.containsKey("CPU max MHz") ? ", max " + m.get("CPU max MHz").replaceAll("\\..*", "") + " MHz" : "",
                            m.getOrDefault("Architecture", "?"));
                }
                case STORAGE: {
                    List<Map<String, String>> d = (List<Map<String, String>>) f.get(Tool.DISKS);
                    if (d == null) return unknown("storage", Tool.DISKS);
                    if (d.isEmpty()) return "lsblk reports no physical disks (this may be a VM or container).";
                    StringBuilder sb = new StringBuilder();
                    for (Map<String, String> x : d) {
                        String name = x.get("name"), tran = x.getOrDefault("tran", "null");
                        String kind;
                        if (name.startsWith("nvme") || "nvme".equals(tran)) kind = "an NVMe SSD";
                        else if ("0".equals(x.get("rota")) || "false".equals(x.get("rota"))) kind = "a SATA/other SSD";
                        else if ("1".equals(x.get("rota")) || "true".equals(x.get("rota"))) kind = "a spinning HDD";
                        else kind = "a disk (type unknown)";
                        sb.append(String.format((IS_WIN ? "%s" : "/dev/%s") + " is %s, %s%s.%n", name, kind, gb(Long.parseLong(x.getOrDefault("size", "0"))),
                                x.get("model") == null || x.get("model").equals("null") ? "" : " (" + x.get("model").trim() + ")"));
                    }
                    return sb.toString().trim();
                }
                case GPU: {
                    List<String> g = (List<String>) f.get(Tool.PCI);
                    if (g == null) return unknown("GPU", Tool.PCI);
                    return g.isEmpty() ? "No GPU/display controller was found on the PCI bus." : "Graphics: " + String.join("; ", g) + ".";
                }
                case OS: {
                    Map<String, String> m = (Map<String, String>) f.get(Tool.OS);
                    return m == null ? unknown("OS", Tool.OS) : "OS: " + m.getOrDefault("name", "unknown") + ", " + (IS_WIN ? "" : "kernel ") + m.getOrDefault("kernel", "unknown") + ".";
                }
                case BATTERY: {
                    Map<String, String> m = (Map<String, String>) f.get(Tool.BATTERY);
                    if (m == null) return "No battery was found (desktop, VM, or not exposed by the system).";
                    return "Battery at " + m.getOrDefault("capacity", "?") + "% (" + m.getOrDefault("status", "unknown") + ")"
                            + (m.containsKey("cycle_count") ? ", " + m.get("cycle_count") + " charge cycles" : "") + ".";
                }
                default:
                    return "I can answer questions about RAM (and upgrades), CPU, storage, GPU, OS and battery. Try: \"Can I add more RAM?\"";
            }
        }
        private String unknown(String what, Tool t) { return "I don't know your " + what + " details: the tool failed (" + f.err(t) + ")."; }
        private static String gb(long bytes) {
            double g = bytes / (1024.0 * 1024 * 1024);
            return g >= 100 || Math.abs(g - Math.round(g)) < 0.05 ? Math.round(g) + " GB" : String.format("%.1f GB", g);
        }
    }

    // ------------------------------------------------------------------ 7. OPTIONAL LOCAL LLM (Ollama) for phrasing
    /** Only used if LLM_URL is set. The model sees verified facts only, so no hallucinated specs; data stays on-machine. */
    static class LocalLlm {
        final String url = System.getenv("LLM_URL"), model = System.getenv().getOrDefault("LLM_MODEL", "llama3.1");
        boolean enabled() { return url != null && !url.isBlank(); }
        String polish(String question, String verifiedAnswer) {
            try {
                String prompt = "Rewrite the VERIFIED ANSWER as a friendly 1-3 sentence reply to the question. Use ONLY facts in it; "
                        + "do not add numbers or specs. If it says something is unknown, keep that.\nQUESTION: " + question
                        + "\nVERIFIED ANSWER: " + verifiedAnswer;
                String body = "{\"model\":\"" + esc(model) + "\",\"prompt\":\"" + esc(prompt) + "\",\"stream\":false}";
                HttpResponse<String> r = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(url + "/api/generate"))
                        .timeout(Duration.ofSeconds(30)).POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                        HttpResponse.BodyHandlers.ofString());
                Matcher m = Pattern.compile("\"response\":\"((?:[^\"\\\\]|\\\\.)*)\"").matcher(r.body());
                if (m.find()) { String t = m.group(1).replace("\\n", "\n").replace("\\\"", "\"").trim(); if (!t.isEmpty()) return t; }
            } catch (Exception ignored) { }
            return verifiedAnswer;   // graceful fallback
        }
        private static String esc(String s) { return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n"); }
    }

    // ------------------------------------------------------------------ 8. CLI
    public static void main(String[] args) throws IOException {
        System.out.println("Detected platform: " + (IS_WIN ? "Windows (PowerShell backend)" : "Linux (native tools backend)"));
        Facts facts = new Facts();
        Router router = new Router();
        Answerer answerer = new Answerer(facts);
        LocalLlm llm = new LocalLlm();
        System.out.println("Hardware assistant (" + (llm.enabled() ? "local LLM phrasing on" : "offline mode") + "). Type 'exit' to quit.");
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        String line;
        while (true) {
            System.out.print("> ");
            if ((line = in.readLine()) == null || line.trim().equalsIgnoreCase("exit")) break;
            if (line.isBlank()) continue;
            Topic t = router.route(line);
            facts.cache.clear(); facts.errors.clear();                // always fresh data (battery, free RAM change)
            String ans = answerer.answer(t);
            System.out.println((llm.enabled() && t != Topic.UNKNOWN ? llm.polish(line, ans) : ans) + "\n");
        }
    }
}
