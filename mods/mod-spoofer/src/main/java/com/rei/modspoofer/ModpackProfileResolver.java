package com.rei.modspoofer;

import net.fabricmc.loader.api.FabricLoader;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Loads per-server modpack spoof profiles generated from Modrinth / CurseForge
 * (`config/mod-spoofer/profiles/<host>.txt`) and can auto-fetch missing packs
 * directly from the public Modrinth API (and CurseForge when `curseforge_key.txt` is present).
 */
public final class ModpackProfileResolver {
    private static final HttpClient HTTP = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(8))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();
    private static final String USER_AGENT = "mod-spoofer/2.1 (Minecraft Fabric)";
    private static final Set<String> FETCHING = ConcurrentHashMap.newKeySet();
    private static final Map<String, List<String>> CACHE = new ConcurrentHashMap<>();
    private static final Pattern SLUG_PATTERN = Pattern.compile("\"slug\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern TITLE_PATTERN = Pattern.compile("\"title\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern PID_PATTERN = Pattern.compile("\"project_id\"\\s*:\\s*\"([A-Za-z0-9]+)\"");
    private static final Pattern FNAME_PATTERN = Pattern.compile("\"file_name\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern FML_MOD_PATTERN = Pattern.compile("FMLMod:([a-zA-Z0-9_.-]+)");
    private static final Pattern QUOTED_MOD_PATTERN = Pattern.compile("(?:mod|require[sd]?|missing|install)\\s+['\"]([a-zA-Z0-9_.-]{2,48})['\"]", Pattern.CASE_INSENSITIVE);
    private static final Pattern MISSING_LIST_PATTERN = Pattern.compile("(?:missing(?:\\s+the\\s+following)?\\s+mods?|incompatible\\s+mod\\s+set|mod\\s+rejections?|requires?\\s+mods?)\\s*[:\\[]\\s*([^\\n]+)", Pattern.CASE_INSENSITIVE);
    private static final Pattern TOKEN_MOD_PATTERN = Pattern.compile("\\b([a-z][a-z0-9_]{2,32})\\b");
    private static final Set<String> STOP_WORDS = Set.of(
            "the", "and", "for", "that", "this", "with", "from", "you", "your", "are", "not",
            "have", "has", "was", "were", "can", "will", "please", "try", "again", "contact",
            "admin", "administrator", "server", "client", "mod", "mods", "missing", "following",
            "required", "require", "requires", "install", "installed", "version", "versions",
            "incompatible", "failed", "failure", "error", "connection", "disconnect", "disconnected",
            "forge", "neoforge", "fabric", "quilt", "vanilla", "minecraft", "network", "channel",
            "channels", "data", "pack", "packs", "registry", "registries", "details", "more",
            "on", "in", "to", "of", "at", "by", "be", "is", "it", "or", "an", "as", "if", "no",
            "list", "set", "expected", "received", "found", "only", "must", "should", "need",
            "needs", "because", "running", "trying", "connect", "supported", "unsupported",
            "outdated", "newer", "older", "above", "below", "between", "any", "all", "none",
            "empty", "null", "true", "false", "unknown", "other", "also", "but", "they", "them",
            "fmlmod", "fml"
    );

    private static Path profilesDir() {
        return FabricLoader.getInstance().getConfigDir().resolve(ModSpooferClient.MOD_ID).resolve("profiles");
    }

    private static String safeHost(String host) {
        if (host == null || host.isBlank()) return "default";
        return host.trim().toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9._-]", "_");
    }

    public static List<String> loadProfileModIds(String host) {
        String key = safeHost(host);
        List<String> cached = CACHE.get(key);
        if (cached != null) return cached;

        try {
            Path dir = profilesDir();
            Path exact = dir.resolve(key + ".txt");
            Path target = null;
            if (Files.isRegularFile(exact)) {
                target = exact;
            } else {
                // Queue/profiles are keyed by bare host while runtime host carries ":port".
                String raw = host == null ? "" : host.trim().toLowerCase(Locale.ROOT);
                int colon = raw.indexOf(':');
                if (colon > 0) {
                    Path hostOnly = dir.resolve(safeHost(raw.substring(0, colon)) + ".txt");
                    if (Files.isRegularFile(hostOnly)) target = hostOnly;
                }
            }
            if (target == null) {
                Path fallback = dir.resolve("default.txt");
                if (Files.isRegularFile(fallback)) target = fallback;
            }
            if (target == null) return Collections.emptyList();

            List<String> mods = parseProfileModIds(Files.readString(target, StandardCharsets.UTF_8));
            CACHE.put(key, mods);
            if (!mods.isEmpty()) {
                ModSpooferClient.LOGGER.info("[ModSpoofer] Loaded modpack profile '{}' ({} mod IDs) for {}",
                        target.getFileName(), mods.size(), host);
            }
            return mods;
        } catch (Throwable e) {
            return Collections.emptyList();
        }
    }

    public static List<String> parseProfileModIds(String content) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        if (content == null) return Collections.emptyList();
        for (String line : content.split("\\R")) {
            String t = line.trim();
            if (!t.startsWith("mod=")) continue;
            String id = t.substring(4).trim().toLowerCase(Locale.ROOT);
            if (!id.isEmpty() && !isBlocked(id) && out.size() < 2048) {
                out.add(id);
            }
        }
        return new ArrayList<>(out);
    }

    public static void ensureProfileAsync(String host, String serverNameOrMotd) {
        if (host == null || host.isBlank() || serverNameOrMotd == null) return;
        String key = safeHost(host);
        if (CACHE.containsKey(key)) return;
        if (!loadProfileModIds(host).isEmpty()) return;

        String query = cleanPackQuery(serverNameOrMotd);
        if (query.length() < 3 || query.equalsIgnoreCase(host)) return;
        if (!FETCHING.add(key)) return;

        Thread t = new Thread(() -> {
            try {
                List<String> mods = fetchModrinthPackMods(query);
                if (!mods.isEmpty()) {
                    CACHE.put(key, mods);
                    saveProfile(key, "modrinth", query, mods);
                    ModSpooferClient.LOGGER.info("[ModSpoofer] Auto-fetched Modrinth pack for '{}' ({}): {} mod IDs",
                            host, query, mods.size());
                }
            } catch (Throwable e) {
                ModSpooferClient.LOGGER.debug("[ModSpoofer] Modrinth auto-fetch skipped for '{}': {}", query, e.getMessage());
            } finally {
                FETCHING.remove(key);
            }
        }, "mod-spoofer-pack-" + key);
        t.setDaemon(true);
        t.start();
    }

    public static List<String> fetchModrinthPackMods(String query) throws Exception {
        String encQ = URLEncoder.encode(query, StandardCharsets.UTF_8);
        String facets = URLEncoder.encode("[[\"project_type:modpack\"]]", StandardCharsets.UTF_8);
        String searchUrl = "https://api.modrinth.com/v2/search?query=" + encQ + "&facets=" + facets + "&limit=3";
        String searchJson = httpGet(searchUrl);

        Matcher slugM = SLUG_PATTERN.matcher(searchJson);
        if (!slugM.find()) return Collections.emptyList();
        String packSlug = slugM.group(1);

        String verJson = httpGet("https://api.modrinth.com/v2/project/" + packSlug + "/version");
        // Extract project IDs and file names from latest version object
        int depIdx = verJson.indexOf("\"dependencies\"");
        if (depIdx < 0) return Collections.emptyList();
        int endArr = verJson.indexOf(']', depIdx);
        String depsSlice = (endArr > depIdx) ? verJson.substring(depIdx, endArr + 1) : verJson.substring(depIdx);

        LinkedHashSet<String> pids = new LinkedHashSet<>();
        LinkedHashSet<String> modIds = new LinkedHashSet<>();
        Matcher pm = PID_PATTERN.matcher(depsSlice);
        while (pm.find() && pids.size() < 200) {
            pids.add(pm.group(1));
        }
        Matcher fm = FNAME_PATTERN.matcher(depsSlice);
        while (fm.find()) {
            String mid = normalizeFromJar(fm.group(1));
            if (mid != null && !isBlocked(mid)) modIds.add(mid);
        }

        List<String> pidList = new ArrayList<>(pids);
        for (int i = 0; i < pidList.size(); i += 60) {
            List<String> chunk = pidList.subList(i, Math.min(i + 60, pidList.size()));
            StringBuilder arr = new StringBuilder("[");
            for (int j = 0; j < chunk.size(); j++) {
                if (j > 0) arr.append(',');
                arr.append('"').append(chunk.get(j)).append('"');
            }
            arr.append(']');
            String url = "https://api.modrinth.com/v2/projects?ids=" + URLEncoder.encode(arr.toString(), StandardCharsets.UTF_8);
            String projJson = httpGet(url);
            Matcher sm = SLUG_PATTERN.matcher(projJson);
            while (sm.find()) {
                String clean = sm.group(1).replace('-', '_').toLowerCase(Locale.ROOT);
                if (!clean.isEmpty() && !isBlocked(clean)) modIds.add(clean);
            }
        }
        Matcher tm = TITLE_PATTERN.matcher(searchJson);
        if (tm.find()) {
            ModSpooferClient.LOGGER.info("[ModSpoofer] Matched Modrinth pack '{}' ({}): {} mods", tm.group(1), packSlug, modIds.size());
        }
        return new ArrayList<>(modIds);
    }

    public static String cleanPackQuery(String raw) {
        String s = raw.replaceAll("§.", " ").replaceAll("[^a-zA-Z0-9 ._-]", " ");
        Set<String> stop = Set.of("welcome", "to", "the", "official", "minecraft", "server", "modpack", "pack", "smp", "a", "an");
        List<String> words = new ArrayList<>();
        for (String w : s.trim().split("\\s+")) {
            if (w.isEmpty()) continue;
            String low = w.toLowerCase(Locale.ROOT);
            if (stop.contains(low)) continue;
            if (low.matches("v?[0-9]+\\.[0-9]+.*")) continue;
            words.add(w);
            if (words.size() >= 5) break;
        }
        return String.join(" ", words);
    }

    private static String normalizeFromJar(String filename) {
        String base = filename.contains("/") ? filename.substring(filename.lastIndexOf('/') + 1) : filename;
        if (base.endsWith(".jar")) base = base.substring(0, base.length() - 4);
        StringBuilder sb = new StringBuilder();
        for (char c : base.toCharArray()) {
            if (c == '-' || c == '_' || c == '+' || c == ' ') {
                if (sb.length() > 0) break;
                continue;
            }
            if (Character.isLetterOrDigit(c)) sb.append(Character.toLowerCase(c));
        }
        String r = sb.toString();
        return (r.length() >= 2 && !r.chars().allMatch(Character::isDigit)) ? r : null;
    }

    private static boolean isBlocked(String id) {
        return id.contains("meteor") || id.contains("viafabric") || id.contains("mod_spoofer") || id.contains("neoforge_bridge");
    }

    private static String httpGet(String url) throws Exception {
        HttpRequest req = HttpRequest.newBuilder(URI.create(url))
                .timeout(Duration.ofSeconds(10))
                .header("User-Agent", USER_AGENT)
                .GET()
                .build();
        HttpResponse<String> resp = HTTP.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new RuntimeException("HTTP " + resp.statusCode());
        }
        return resp.body();
    }

    public static List<String> extractMissingModsFromReason(String reason) {
        if (reason == null || reason.isBlank()) return Collections.emptyList();
        String clean = reason.replaceAll("§.", " ");
        LinkedHashSet<String> found = new LinkedHashSet<>();

        // 1. Forge FMLMod:<modid>{ver}
        Matcher fml = FML_MOD_PATTERN.matcher(clean);
        while (fml.find()) {
            addIfValidModId(fml.group(1), found);
        }

        // 2. Quoted mod names: mod 'create', missing "jei"
        Matcher q = QUOTED_MOD_PATTERN.matcher(clean);
        while (q.find()) {
            addIfValidModId(q.group(1), found);
        }

        // 3. Explicit missing-mods lists: "Missing mods: create (0.5), jei, mekanism"
        Matcher ml = MISSING_LIST_PATTERN.matcher(clean);
        while (ml.find()) {
            String tail = ml.group(1);
            // Cut off trailing parenthetical prose sentences if any
            int stop = tail.indexOf(']');
            if (stop >= 0) tail = tail.substring(0, stop);
            // Strip version clauses like (1.2.3) or {4.0}
            String noVers = tail.replaceAll("\\([^)]*\\)", " ").replaceAll("\\{[^}]*\\}", " ");
            Matcher tok = TOKEN_MOD_PATTERN.matcher(noVers.toLowerCase(Locale.ROOT));
            while (tok.find() && found.size() < 256) {
                addIfValidModId(tok.group(1), found);
            }
        }

        // 4. Generic NeoForge/Fabric bullet lines like "- create 0.5.1" or "create@1.2.3"
        for (String line : clean.split("\\R")) {
            String t = line.trim();
            if (t.startsWith("-") || t.startsWith("*") || t.contains("@")) {
                String stripped = t.replaceFirst("^[-*•\\s]+", "");
                int sep = stripped.indexOf(' ');
                if (sep < 0) sep = stripped.indexOf('@');
                if (sep < 0) sep = stripped.indexOf(':');
                String candidate = (sep > 0 ? stripped.substring(0, sep) : stripped).trim();
                if (candidate.matches("[a-zA-Z][a-zA-Z0-9_]{2,32}")) {
                    addIfValidModId(candidate, found);
                }
            }
        }

        return new ArrayList<>(found);
    }

    private static void addIfValidModId(String raw, Set<String> out) {
        if (raw == null) return;
        String id = raw.trim().toLowerCase(Locale.ROOT).replace('-', '_');
        if (id.length() < 2 || id.length() > 40) return;
        if (STOP_WORDS.contains(id) || isBlocked(id)) return;
        if (!id.matches("[a-z][a-z0-9_.]*")) return;
        out.add(id);
    }

    /**
     * Extracts missing mod IDs from a server kick reason and appends newly discovered IDs
     * to `config/mod-spoofer/profiles/<host>.txt` and the live in-memory cache.
     * Returns only the NEW mod IDs added during this call.
     */
    public static List<String> learnMissingModsForHost(String host, String reason) {
        List<String> extracted = extractMissingModsFromReason(reason);
        if (extracted.isEmpty()) return Collections.emptyList();

        String key = safeHost(host);
        List<String> existing = new ArrayList<>(loadProfileModIds(host));
        LinkedHashSet<String> merged = new LinkedHashSet<>(existing);
        List<String> newlyAdded = new ArrayList<>();
        for (String id : extracted) {
            if (merged.add(id)) {
                newlyAdded.add(id);
            }
        }
        if (!newlyAdded.isEmpty()) {
            List<String> updated = new ArrayList<>(merged);
            CACHE.put(key, updated);
            saveProfile(key, "learned_from_kick", host, updated);
            ModSpooferClient.LOGGER.info(
                    "[ModSpoofer] Learned {} missing mod(s) from kick on {}: {}",
                    newlyAdded.size(), host, newlyAdded
            );
        }
        return newlyAdded;
    }

    private static void saveProfile(String safeHost, String source, String pack, List<String> mods) {
        try {
            Path dir = profilesDir();
            Files.createDirectories(dir);
            StringBuilder sb = new StringBuilder();
            sb.append("# Auto-fetched modpack spoof profile\n");
            sb.append("source=").append(source).append('\n');
            sb.append("pack=").append(pack).append('\n');
            for (String m : mods) {
                sb.append("mod=").append(m).append('\n');
            }
            Files.writeString(dir.resolve(safeHost + ".txt"), sb.toString(), StandardCharsets.UTF_8);
        } catch (Throwable ignored) {
        }
    }
}
