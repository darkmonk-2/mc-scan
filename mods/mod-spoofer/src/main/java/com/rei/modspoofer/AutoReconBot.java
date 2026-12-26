package com.rei.modspoofer;

import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.client.multiplayer.ClientLevel;
import net.minecraft.client.multiplayer.ClientPacketListener;
import net.minecraft.client.multiplayer.PlayerInfo;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.client.multiplayer.resolver.ServerAddress;
import net.minecraft.core.BlockPos;
import net.minecraft.core.registries.BuiltInRegistries;
import net.minecraft.resources.Identifier;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.entity.EntityType;
import net.minecraft.world.level.block.state.BlockState;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.*;

/**
 * In-game background recon bot state machine driven from Minecraft.tick().
 * Reads `config/mod-spoofer/queue.txt`, switches ViaFabricPlus per server,
 * connects with mod spoofing/obfuscation active, scans REAL decoded blocks/entities/tablist,
 * appends JSONL reports to `config/mod-spoofer/bot_results.jsonl`, and advances to next server.
 */
public final class AutoReconBot {
    private enum State {
        IDLE,
        PROBING,
        CONNECTING,
        WAIT_WORLD,
        COOLDOWN
    }

    private static State state = State.IDLE;
    private static String currentTarget = null;
    private static int currentProtocol = 0;
    private static volatile int probedProtocol = Integer.MIN_VALUE;
    private static long stateEnteredMs = 0L;
    private static String lastDisconnectReason = null;
    private static final Set<String> RETRIED_HOSTS = new HashSet<>();
    private static final List<String> LAST_LEARNED_MODS = new ArrayList<>();
    private static boolean currentIsRetry = false;
    private static final long PROBE_TIMEOUT_MS = 3_500L;
    private static final long CONNECT_IDLE_TIMEOUT_MS = 30_000L;
    private static final long CONNECT_MAX_TIMEOUT_MS = 120_000L;
    private static final long WORLD_SETTLE_MS = 4_000L;
    private static final long WORLD_SETTLE_MAX_MS = 20_000L;
    private static final long SCAN_RETRY_MS = 250L;
    private static long lastScanAttemptMs = 0L;
    private static final long COOLDOWN_MS = 1_200L;
    private static final long IDLE_POLL_MS = 1_000L;
    private static long lastPollMs = 0L;

    public static boolean isBusy() {
        return state != State.IDLE;
    }

    public static void notifyDisconnect(String reason) {
        if (state == State.CONNECTING || state == State.WAIT_WORLD) {
            lastDisconnectReason = reason != null ? reason : "disconnected";
        }
    }

    public static void tick(Minecraft mc) {
        long now = System.currentTimeMillis();
        if (state != State.IDLE && mc.options != null && mc.options.pauseOnLostFocus) {
            mc.options.pauseOnLostFocus = false;
        }
        switch (state) {
            case IDLE -> {
                if (now - lastPollMs < IDLE_POLL_MS) return;
                lastPollMs = now;
                String line = popNextQueueLine();
                if (line == null) return;
                startTarget(mc, line, now);
            }
            case PROBING -> {
                int p = probedProtocol;
                if (p == Integer.MIN_VALUE && now - stateEnteredMs < PROBE_TIMEOUT_MS) {
                    return;
                }
                if (p >= 4 && p <= 1000) {
                    currentProtocol = p;
                    ServerAddress addr = ServerAddress.parseString(currentTarget);
                    ModSpooferClient.cacheVersion(addr.getHost(), p);
                    ModSpooferClient.applyViaProtocol(p);
                    ModSpooferClient.LOGGER.info("[AutoRecon] Pre-probed {} -> protocol {}", currentTarget, p);
                } else {
                    ModSpooferClient.LOGGER.info("[AutoRecon] Pre-probe for {} returned no protocol -> proceeding with current Via version", currentTarget);
                }
                launchConnect(mc, currentTarget, currentProtocol, now);
            }
            case CONNECTING -> {
                if (mc.level != null && mc.player != null && mc.getConnection() != null) {
                    NeoForgeAutoRetry.onJoinedWorld();
                    state = State.WAIT_WORLD;
                    stateEnteredMs = now;
                    lastScanAttemptMs = 0L;
                    ModSpooferClient.LOGGER.info("[AutoRecon] Joined {} -> waiting {}ms for chunks/entities", currentTarget, WORLD_SETTLE_MS);
                    return;
                }
                if (lastDisconnectReason != null) {
                    finishFailure("disconnected", lastDisconnectReason, now);
                    return;
                }
                long idleMs = now - Math.max(stateEnteredMs, ModSpooferClient.getLastActivityMs());
                if (idleMs > CONNECT_IDLE_TIMEOUT_MS || now - stateEnteredMs > CONNECT_MAX_TIMEOUT_MS) {
                    finishFailure("timeout", "connect timeout", now);
                    safeDisconnect(mc);
                }
            }
            case WAIT_WORLD -> {
                if (mc.level == null || mc.player == null || mc.getConnection() == null) {
                    finishFailure("disconnected", lastDisconnectReason != null ? lastDisconnectReason : "lost world", now);
                    return;
                }
                if (now - stateEnteredMs >= WORLD_SETTLE_MS && now - lastScanAttemptMs >= SCAN_RETRY_MS) {
                    lastScanAttemptMs = now;
                    ScanReport rep = scanLoadedWorld(mc);
                    // Slow modded/translated worlds can still have no chunks loaded when the fixed settle
                    // window elapses (seen as a false "void" verdict). Keep polling until the spawn area
                    // has decoded blocks, bounded by WORLD_SETTLE_MAX_MS.
                    if (rep.nonAirBlocks == 0 && now - stateEnteredMs < WORLD_SETTLE_MAX_MS) {
                        return;
                    }
                    appendResultJsonl(rep);
                    ModSpooferClient.LOGGER.info(
                            "[AutoRecon] {} -> ok | loader={} | brand={} | spoofMods={} | spoofCh={} | players={} | ent={} | life={} | built={} | lava={} | verdict={} ({})",
                            currentTarget, rep.loaderDetected, rep.serverBrand, rep.spoofedMods, rep.spoofedChannels,
                            rep.players.size(), rep.entitiesTotal, rep.hasLife,
                            rep.playerBlocks, rep.lavaBlocks, rep.griefVerdict, String.join(",", rep.griefSignals)
                    );
                    safeDisconnect(mc);
                    state = State.COOLDOWN;
                    stateEnteredMs = now;
                }
            }
            case COOLDOWN -> {
                if (now - stateEnteredMs >= COOLDOWN_MS) {
                    currentTarget = null;
                    currentProtocol = 0;
                    lastDisconnectReason = null;
                    ModSpooferClient.setActiveTargetHost(null);
                    state = State.IDLE;
                }
            }
        }
    }

    private static void startTarget(Minecraft mc, String line, long now) {
        String hostPort = line;
        int proto = 0;
        int bar = line.indexOf('|');
        if (bar > 0) {
            hostPort = line.substring(0, bar).trim();
            try {
                proto = Integer.parseInt(line.substring(bar + 1).trim());
            } catch (NumberFormatException ignored) {
                proto = 0;
            }
        }
        if (hostPort.isEmpty()) return;

        // Keep running smoothly when Minecraft window is unfocused / minimized
        if (mc.options != null) {
            mc.options.pauseOnLostFocus = false;
        }
        safeDisconnect(mc);

        currentTarget = hostPort;
        currentProtocol = proto;
        lastDisconnectReason = null;
        currentIsRetry = false;
        LAST_LEARNED_MODS.clear();
        RETRIED_HOSTS.remove(hostPort.toLowerCase(Locale.ROOT));

        ModSpooferClient.clearFabricCapture();
        ModSpooferClient.clearLoginQueryCache();
        ModSpooferClient.setActiveTargetHost(hostPort);
        ModSpooferClient.resetConnectionTelemetry();
        NeoForgeAutoRetry.resetForTarget(hostPort);

        ServerAddress addr = ServerAddress.parseString(hostPort);
        if (proto >= 4 && proto <= 1000) {
            ModSpooferClient.cacheVersion(addr.getHost(), proto);
            ModSpooferClient.applyViaProtocol(proto);
            launchConnect(mc, hostPort, proto, now);
            return;
        }
        Integer cached = ModSpooferClient.getCachedProtocol(addr.getHost());
        if (cached != null) {
            currentProtocol = cached;
            ModSpooferClient.applyViaProtocol(cached);
            launchConnect(mc, hostPort, cached, now);
            return;
        }

        // Pre-probe SLP protocol off the render thread before starting the real connection
        probedProtocol = Integer.MIN_VALUE;
        state = State.PROBING;
        stateEnteredMs = now;
        final String probeHost = addr.getHost();
        final int probePort = addr.getPort() > 0 ? addr.getPort() : 25565;
        Thread probeThread = new Thread(() -> {
            int p = ModSpooferClient.probeSlpProtocol(probeHost, probePort, 2200);
            probedProtocol = p;
        }, "auto-recon-slp-" + probeHost);
        probeThread.setDaemon(true);
        probeThread.start();
    }

    private static void launchConnect(Minecraft mc, String hostPort, int proto, long now) {
        ServerAddress addr = ServerAddress.parseString(hostPort);
        ModSpooferClient.LOGGER.info("[AutoRecon] Connecting to {} (protocol={}) in background", hostPort, proto);
        ServerData data = new ServerData(hostPort, hostPort, ServerData.Type.OTHER);
        ConnectScreen.startConnecting(new TitleScreen(), mc, addr, data, false, null);
        state = State.CONNECTING;
        stateEnteredMs = now;
    }

    private static void finishFailure(String status, String reason, long now) {
        String target = currentTarget != null ? currentTarget : "unknown";
        String hostOnly = target.contains(":") ? target.substring(0, target.indexOf(':')) : target;
        List<String> newlyLearned = ModpackProfileResolver.learnMissingModsForHost(hostOnly, reason);
        if (!newlyLearned.isEmpty()) {
            LAST_LEARNED_MODS.addAll(newlyLearned);
        }
        // Auto-retry NeoForge "Incompatible client" kicks immediately when bridge profile updated!
        boolean retryNeoForge = NeoForgeAutoRetry.isRetryScheduled()
                || NeoForgeAutoRetry.onConfigDisconnect(target, reason);
        boolean retryLearned = !newlyLearned.isEmpty() && RETRIED_HOSTS.add(target.toLowerCase(Locale.ROOT));
        if (retryNeoForge || retryLearned) {
            ModSpooferClient.LOGGER.info(
                    "[AutoRecon] Fast auto-retrying {} (neoforge={}, learned={})",
                    target, retryNeoForge, newlyLearned
            );
            String retryTarget = target;
            int retryProto = currentProtocol;
            Minecraft mc = Minecraft.getInstance();
            if (mc != null) {
                safeDisconnect(mc);
                ServerAddress addr = ServerAddress.parseString(retryTarget);
                ServerData data = new ServerData(retryTarget, retryTarget, ServerData.Type.OTHER);
                currentTarget = retryTarget;
                currentProtocol = retryProto;
                currentIsRetry = true;
                lastDisconnectReason = null;
                ConnectScreen.startConnecting(new TitleScreen(), mc, addr, data, false, null);
                state = State.CONNECTING;
                stateEnteredMs = now;
                return;
            }
        }

        ScanReport rep = new ScanReport();
        rep.address = target;
        rep.protocol = currentProtocol;
        rep.status = status;
        rep.disconnectReason = reason;
        rep.retriedWithLearnedMods = currentIsRetry;
        rep.learnedMods.addAll(LAST_LEARNED_MODS);
        rep.loaderDetected = ModSpooferClient.getLastLoaderDetected();
        rep.serverBrand = ModSpooferClient.getLastServerBrand();
        rep.spoofedMods = ModSpooferClient.getLastSpoofedMods();
        rep.spoofedChannels = ModSpooferClient.getLastSpoofedChannels();
        rep.griefVerdict = status.contains("online") ? "online_mode" : "unknown";
        if (reason != null) {
            String low = reason.toLowerCase(Locale.ROOT);
            if (low.contains("verify username") || low.contains("authentication") || low.contains("online mode")) {
                rep.status = "online_mode";
                rep.authRequired = true;
            }
        }
        appendResultJsonl(rep);
        ModSpooferClient.LOGGER.info("[AutoRecon] {} -> {} (learned={}, retry={}, reason={})",
                currentTarget, rep.status, rep.learnedMods, rep.retriedWithLearnedMods, reason);
        state = State.COOLDOWN;
        stateEnteredMs = now;
        lastDisconnectReason = null;
    }

    private static void safeDisconnect(Minecraft mc) {
        try {
            if (mc.level != null || mc.getConnection() != null) {
                mc.disconnect(new TitleScreen(), false);
            }
        } catch (Throwable ignored) {
        } finally {
            ModSpooferClient.closeActiveChannel();
        }
    }

    public static ScanReport scanLoadedWorld(Minecraft mc) {
        ScanReport rep = new ScanReport();
        rep.address = currentTarget != null ? currentTarget : "unknown";
        rep.protocol = currentProtocol;
        rep.status = "ok";
        rep.loaderDetected = ModSpooferClient.getLastLoaderDetected();
        rep.serverBrand = ModSpooferClient.getLastServerBrand();
        rep.spoofedMods = ModSpooferClient.getLastSpoofedMods();
        rep.spoofedChannels = ModSpooferClient.getLastSpoofedChannels();

        ClientPacketListener conn = mc.getConnection();
        if (conn != null) {
            TreeSet<String> names = new TreeSet<>();
            for (PlayerInfo info : conn.getOnlinePlayers()) {
                if (info != null && info.getProfile() != null && info.getProfile().name() != null) {
                    String n = info.getProfile().name().replaceAll("§.", "").trim();
                    if (!n.isEmpty()) names.add(n);
                }
            }
            rep.players.addAll(names);
        }

        ClientLevel level = mc.level;
        BlockPos origin = mc.player.blockPosition();
        rep.spawnX = origin.getX();
        rep.spawnY = origin.getY();
        rep.spawnZ = origin.getZ();

        // Entities / mobs / animals / players scan
        for (Entity e : level.entitiesForRendering()) {
            if (e == null || e == mc.player) continue;
            rep.entitiesTotal++;
            Identifier key = EntityType.getKey(e.getType());
            String path = key != null ? key.getPath() : "";
            if ("player".equals(path)) rep.otherPlayers++;
            else if ("villager".equals(path) || "wandering_trader".equals(path) || "iron_golem".equals(path)) rep.passiveMobs++;
            else if (isPassiveAnimal(path)) rep.passiveMobs++;
            else if (isHostileMob(path)) rep.hostileMobs++;
            else if ("item".equals(path)) rep.droppedItems++;
        }

        // Real decoded blocks around spawn: 25 x 17 x 25 (10,625 blocks — runs in <5 ms)
        int rx = 12, ry = 8, rz = 12;
        BlockPos.MutableBlockPos mpos = new BlockPos.MutableBlockPos();
        for (int dx = -rx; dx <= rx; dx++) {
            for (int dy = -ry; dy <= ry; dy++) {
                for (int dz = -rz; dz <= rz; dz++) {
                    mpos.set(origin.getX() + dx, origin.getY() + dy, origin.getZ() + dz);
                    BlockState bs = level.getBlockState(mpos);
                    Identifier id = BuiltInRegistries.BLOCK.getKey(bs.getBlock());
                    String name = id != null ? id.getPath() : "air";
                    if (name.endsWith("air")) continue;
                    rep.nonAirBlocks++;
                    classifyBlock(name, rep);
                }
            }
        }

        finalizeVerdict(rep);
        return rep;
    }

    public static void classifyBlock(String path, ScanReport rep) {
        if ("lava".equals(path)) rep.lavaBlocks++;
        else if ("water".equals(path)) rep.waterBlocks++;
        else if ("fire".equals(path) || "soul_fire".equals(path)) rep.fireBlocks++;
        else if ("tnt".equals(path)) rep.tntBlocks++;
        else if ("obsidian".equals(path) || "crying_obsidian".equals(path)) rep.obsidianBlocks++;
        else if ("cobblestone".equals(path) || "mossy_cobblestone".equals(path)) rep.cobbleBlocks++;
        else if (isPlayerPlacedBlock(path)) rep.playerBlocks++;
    }

    public static void finalizeVerdict(ScanReport rep) {
        rep.hasLife = rep.entitiesTotal > 0 || !rep.players.isEmpty() || rep.playerBlocks > 0;
        rep.playerBlocksNearSpawn = rep.playerBlocks > 0;
        if (rep.nonAirBlocks == 0) {
            rep.griefVerdict = "void";
            rep.griefScore = 0;
            rep.griefSignals.add("empty_void_spawn");
            return;
        }
        int score = 0;
        if (rep.lavaBlocks >= 40) {
            score += 45;
            rep.griefSignals.add("heavy_lava(" + rep.lavaBlocks + ")");
        } else if (rep.lavaBlocks >= 8) {
            score += 20;
            rep.griefSignals.add("lava(" + rep.lavaBlocks + ")");
        }
        if (rep.fireBlocks >= 6) {
            score += 25;
            rep.griefSignals.add("fire(" + rep.fireBlocks + ")");
        }
        if (rep.tntBlocks >= 3) {
            score += 35;
            rep.griefSignals.add("tnt(" + rep.tntBlocks + ")");
        }
        if (rep.cobbleBlocks >= 80 && rep.lavaBlocks >= 5 && rep.waterBlocks >= 5) {
            score += 30;
            rep.griefSignals.add("lavacast_pattern");
        }
        if (rep.obsidianBlocks >= 20) {
            score += 15;
            rep.griefSignals.add("obsidian_cluster(" + rep.obsidianBlocks + ")");
        }
        if (rep.playerBlocks >= 15) {
            rep.griefSignals.add("player_base_blocks(" + rep.playerBlocks + ")");
        } else if (rep.playerBlocks > 0) {
            rep.griefSignals.add("player_blocks(" + rep.playerBlocks + ")");
        }
        rep.griefScore = Math.min(100, score);
        if (rep.griefScore >= 50) rep.griefVerdict = "likely_griefed";
        else if (rep.griefScore >= 20) rep.griefVerdict = "suspicious";
        else rep.griefVerdict = "clean";
    }

    private static boolean isPlayerPlacedBlock(String p) {
        return p.contains("chest") || p.contains("barrel") || p.contains("shulker_box")
                || p.contains("furnace") || p.contains("smoker") || p.contains("crafting_table")
                || p.contains("bed") || p.contains("torch") || p.contains("lantern")
                || p.contains("sign") || p.contains("door") || p.contains("trapdoor")
                || p.contains("planks") || p.contains("glass") || p.contains("banner")
                || p.contains("hopper") || p.contains("anvil") || p.contains("beacon")
                || p.contains("enchanting_table") || p.contains("lectern") || p.contains("ladder")
                || p.contains("bricks") || p.contains("nether_portal") || p.contains("campfire")
                || p.contains("jukebox") || p.contains("brewing_stand") || p.contains("fence");
    }

    private static boolean isPassiveAnimal(String p) {
        return switch (p) {
            case "cow", "sheep", "pig", "chicken", "horse", "donkey", "mule", "wolf", "cat",
                 "rabbit", "fox", "bee", "turtle", "frog", "goat", "llama", "panda", "axolotl",
                 "dolphin", "squid", "glow_squid", "cod", "salmon", "bat", "camel", "armadillo", "sniffer" -> true;
            default -> false;
        };
    }

    private static boolean isHostileMob(String p) {
        return switch (p) {
            case "zombie", "skeleton", "creeper", "spider", "cave_spider", "enderman", "witch",
                 "slime", "phantom", "drowned", "husk", "stray", "pillager", "vindicator", "evoker",
                 "ravager", "blaze", "ghast", "wither_skeleton", "piglin", "hoglin", "warden", "breeze" -> true;
            default -> false;
        };
    }

    private static Path queueFile() {
        return FabricLoader.getInstance().getConfigDir().resolve(ModSpooferClient.MOD_ID).resolve("queue.txt");
    }

    private static Path resultsFile() {
        return FabricLoader.getInstance().getConfigDir().resolve(ModSpooferClient.MOD_ID).resolve("bot_results.jsonl");
    }

    private static String popNextQueueLine() {
        try {
            Path qf = queueFile();
            if (!Files.isRegularFile(qf)) return null;
            List<String> lines = Files.readAllLines(qf, StandardCharsets.UTF_8);
            String picked = null;
            List<String> rest = new ArrayList<>();
            for (String raw : lines) {
                String t = raw.trim();
                if (t.isEmpty() || t.startsWith("#")) continue;
                if (picked == null) picked = t;
                else rest.add(t);
            }
            if (picked == null) return null;
            Files.write(qf, rest, StandardCharsets.UTF_8);
            return picked;
        } catch (Throwable e) {
            return null;
        }
    }

    private static void appendResultJsonl(ScanReport rep) {
        try {
            Path rf = resultsFile();
            Files.createDirectories(rf.getParent());
            Files.writeString(
                    rf,
                    rep.toJson() + "\n",
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.APPEND
            );
        } catch (Throwable e) {
            ModSpooferClient.LOGGER.warn("[AutoRecon] Failed writing bot_results.jsonl: {}", e.getMessage());
        }
    }

    public static final class ScanReport {
        public String address = "";
        public int protocol = 0;
        public String status = "unknown";
        public boolean authRequired = false;
        public String disconnectReason = null;
        public final List<String> players = new ArrayList<>();
        public int spawnX, spawnY, spawnZ;
        public long nonAirBlocks = 0;
        public long lavaBlocks = 0;
        public long waterBlocks = 0;
        public long fireBlocks = 0;
        public long tntBlocks = 0;
        public long obsidianBlocks = 0;
        public long cobbleBlocks = 0;
        public long playerBlocks = 0;
        public int entitiesTotal = 0;
        public int otherPlayers = 0;
        public int passiveMobs = 0;
        public int hostileMobs = 0;
        public int droppedItems = 0;
        public boolean hasLife = false;
        public boolean playerBlocksNearSpawn = false;
        public int griefScore = 0;
        public String griefVerdict = "unknown";
        public final List<String> griefSignals = new ArrayList<>();
        public boolean retriedWithLearnedMods = false;
        public final List<String> learnedMods = new ArrayList<>();
        public String loaderDetected = "unknown";
        public String serverBrand = "";
        public int spoofedMods = 0;
        public int spoofedChannels = 0;

        public String toJson() {
            StringBuilder sb = new StringBuilder();
            sb.append('{');
            sb.append("\"source\":\"ingame_bot\",");
            sb.append("\"address\":").append(jstr(address)).append(',');
            sb.append("\"protocol\":").append(protocol).append(',');
            sb.append("\"status\":").append(jstr(status)).append(',');
            sb.append("\"auth_required\":").append(authRequired).append(',');
            sb.append("\"disconnect_reason\":").append(disconnectReason == null ? "null" : jstr(disconnectReason)).append(',');
            sb.append("\"bot_players\":[");
            for (int i = 0; i < players.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(jstr(players.get(i)));
            }
            sb.append("],\"spawn_pos\":[").append(spawnX).append(',').append(spawnY).append(',').append(spawnZ).append("],");
            sb.append("\"non_air_blocks\":").append(nonAirBlocks).append(',');
            sb.append("\"lava_blocks\":").append(lavaBlocks).append(',');
            sb.append("\"water_blocks\":").append(waterBlocks).append(',');
            sb.append("\"fire_blocks\":").append(fireBlocks).append(',');
            sb.append("\"tnt_blocks\":").append(tntBlocks).append(',');
            sb.append("\"obsidian_blocks\":").append(obsidianBlocks).append(',');
            sb.append("\"cobble_blocks\":").append(cobbleBlocks).append(',');
            sb.append("\"built_blocks\":").append(playerBlocks).append(',');
            sb.append("\"entities_total\":").append(entitiesTotal).append(',');
            sb.append("\"passive_mobs\":").append(passiveMobs).append(',');
            sb.append("\"hostile_mobs\":").append(hostileMobs).append(',');
            sb.append("\"other_players\":").append(otherPlayers).append(',');
            sb.append("\"dropped_items\":").append(droppedItems).append(',');
            sb.append("\"has_life\":").append(hasLife).append(',');
            sb.append("\"player_blocks_near_spawn\":").append(playerBlocksNearSpawn).append(',');
            sb.append("\"grief_score\":").append(griefScore).append(',');
            sb.append("\"grief_verdict\":").append(jstr(griefVerdict)).append(',');
            sb.append("\"grief_signals\":[");
            for (int i = 0; i < griefSignals.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(jstr(griefSignals.get(i)));
            }
            sb.append("],\"retried_with_learned_mods\":").append(retriedWithLearnedMods);
            sb.append(",\"loader_detected\":").append(jstr(loaderDetected));
            sb.append(",\"server_brand\":").append(jstr(serverBrand));
            sb.append(",\"spoofed_mods\":").append(spoofedMods);
            sb.append(",\"spoofed_channels\":").append(spoofedChannels);
            sb.append(",\"learned_mods\":[");
            for (int i = 0; i < learnedMods.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(jstr(learnedMods.get(i)));
            }
            sb.append("],\"ts\":").append(System.currentTimeMillis());
            sb.append('}');
            return sb.toString();
        }

        private static String jstr(String s) {
            if (s == null) return "null";
            StringBuilder out = new StringBuilder("\"");
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"' -> out.append("\\\"");
                    case '\\' -> out.append("\\\\");
                    case '\n' -> out.append("\\n");
                    case '\r' -> out.append("\\r");
                    case '\t' -> out.append("\\t");
                    default -> {
                        if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
                        else out.append(c);
                    }
                }
            }
            out.append('"');
            return out.toString();
        }
    }
}
