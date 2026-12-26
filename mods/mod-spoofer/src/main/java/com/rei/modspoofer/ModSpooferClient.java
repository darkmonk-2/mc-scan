package com.rei.modspoofer;

import io.netty.buffer.ByteBuf;
import io.netty.buffer.Unpooled;
import net.fabricmc.api.ClientModInitializer;
import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.network.protocol.login.custom.CustomQueryPayload;
import net.minecraft.network.protocol.login.custom.DiscardedQueryPayload;
import net.minecraft.resources.Identifier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class ModSpooferClient implements ClientModInitializer {
    public static final String MOD_ID = "mod-spoofer";
    public static final Logger LOGGER = LoggerFactory.getLogger(MOD_ID);

    private static final int MAX_PAYLOAD_BYTES = 1024 * 1024;
    private static final Identifier FML_HANDSHAKE = Identifier.fromNamespaceAndPath("fml", "handshake");
    // Identity map: DiscardedQueryPayload is a record whose equals() compares only the channel id,
    // and every Forge login query shares the channel fml:loginwrapper. WeakHashMap/value equality
    // would collapse all queued queries into one entry and hand the wrong bytes to a reply.
    private static final Map<DiscardedQueryPayload, byte[]> QUERY_BYTES =
            Collections.synchronizedMap(new IdentityHashMap<>());
    private static final Map<String, Integer> VERSION_CACHE = new ConcurrentHashMap<>();
    private static final Set<String> DETECTING_HOSTS = ConcurrentHashMap.newKeySet();

    private static volatile boolean viaInitialized = false;
    private static volatile Object viaTranslator = null;
    private static volatile Method viaSetTargetVersion = null;
    private static volatile Method protocolGetById = null;
    private static volatile Method protocolIsKnown = null;
    private static volatile Method protocolGetName = null;

    private static volatile boolean obfuscateEnabled = true;
    private static volatile boolean fabricEchoEnabled = true;
    private static volatile String spoofedBrand = "vanilla";

    // Fabric API common networking state captured from the server for THIS connection.
    // The server's own CommonRegisterPayload / CommonVersionPayload are immutable records, so we
    // replay the very same instances back as the client's answer: the channel set then claims
    // every modded channel the server announced instead of the client's real (hidden) channels.
    private static volatile CustomPacketPayload fabricServerRegister = null;
    private static volatile CustomPacketPayload fabricServerVersion = null;
    private static volatile String fabricServerRegisterSummary = "none";
    private static volatile String lastLoaderDetected = "unknown";
    private static volatile String lastServerBrand = "";
    private static volatile int lastSpoofedMods = 0;
    private static volatile int lastSpoofedChannels = 0;
    private static volatile String activeTargetHost = null;
    private static volatile Object activeNettyChannel = null;
    private static volatile long lastActivityMs = 0L;
    private static final Set<String> HIDDEN_NAMESPACES = Set.of(
            "meteor-client", "meteor", "viafabricplus", "viaversion", "viabackwards",
            "viaaprilfools", "vialegacy", "mod-spoofer", "neoforge-bridge", "fabric-registry-sync-v0",
            "fabric-networking-api-v1", "fabric-api-base", "fabric-command-api-v2",
            "fabric-lifecycle-events-v1", "fabric-particles-v1", "fabric-resource-loader-v0",
            "fabric-resource-loader-v1"
    );

    @Override
    public void onInitializeClient() {
        loadConfig();
        loadVersionCache();
        LOGGER.info("[ModSpoofer] v2.0 initialized (obfuscate={}, brand={}, FML spoof, ViaFabricPlus auto-version, in-game AutoReconBot)",
                obfuscateEnabled, spoofedBrand);
    }

    public static boolean isObfuscateEnabled() {
        return obfuscateEnabled;
    }

    public static boolean isFabricEchoEnabled() {
        return fabricEchoEnabled;
    }

    /** Captured c:register from the server (CommonRegisterPayload) for the current connection. */
    public static void captureFabricRegister(CustomPacketPayload payload) {
        if (payload == null) return;
        fabricServerRegister = payload;
        Object version = invokeAccessor(payload, "version");
        Object protocol = invokeAccessor(payload, "protocol");
        Object channels = invokeAccessor(payload, "channels");
        int channelCount = channels instanceof Collection<?> c ? c.size() : -1;
        fabricServerRegisterSummary = "version=" + version + " protocol=" + protocol + " channels=" + channelCount;
        recordLoader("fabric");
        if (channelCount > 0) recordSpoofedChannels(channelCount);
        LOGGER.info("[ModSpoofer] Captured server c:register ({}) -> will echo it as client registration", fabricServerRegisterSummary);
    }

    /** Captured c:version from the server (CommonVersionPayload). */
    public static void captureFabricVersion(CustomPacketPayload payload) {
        if (payload == null) return;
        fabricServerVersion = payload;
        Object versions = invokeAccessor(payload, "versions");
        LOGGER.info("[ModSpoofer] Captured server c:version ({}) -> will echo it as client version", versions);
    }

    public static CustomPacketPayload getFabricServerRegister() {
        return fabricServerRegister;
    }

    public static CustomPacketPayload getFabricServerVersion() {
        return fabricServerVersion;
    }

    public static void clearFabricCapture() {
        fabricServerRegister = null;
        fabricServerVersion = null;
        fabricServerRegisterSummary = "none";
    }

    public static void clearLoginQueryCache() {
        QUERY_BYTES.clear();
    }

    public static void resetConnectionTelemetry() {
        lastLoaderDetected = "unknown";
        lastServerBrand = "";
        lastSpoofedMods = 0;
        lastSpoofedChannels = 0;
        lastActivityMs = System.currentTimeMillis();
    }

    public static void setActiveTargetHost(String hostPort) {
        if (hostPort == null || hostPort.isBlank()) {
            activeTargetHost = null;
            activeNettyChannel = null;
            return;
        }
        String h = hostPort.trim().toLowerCase(Locale.ROOT);
        int colon = h.indexOf(':');
        activeTargetHost = colon >= 0 ? h.substring(0, colon) : h;
        activeNettyChannel = null;
    }

    public static void bindActiveChannel(Object channel) {
        if (channel != null && activeNettyChannel == null) {
            activeNettyChannel = channel;
        }
    }

    public static boolean isActiveChannel(Object channel) {
        Object cur = activeNettyChannel;
        return cur == null || cur == channel;
    }

    public static void closeActiveChannel() {
        Object cur = activeNettyChannel;
        activeNettyChannel = null;
        if (cur instanceof io.netty.channel.Channel ch && ch.isOpen()) {
            try {
                ch.close();
            } catch (Throwable ignored) {
            }
        }
    }

    public static boolean matchesActiveHost(String host) {
        String active = activeTargetHost;
        if (active == null || active.isEmpty() || host == null || host.isBlank()) return true;
        String h = host.trim().toLowerCase(Locale.ROOT);
        int colon = h.indexOf(':');
        String hostOnly = colon >= 0 ? h.substring(0, colon) : h;
        return active.equals(hostOnly);
    }

    public static void touchActivity() {
        lastActivityMs = System.currentTimeMillis();
    }

    public static long getLastActivityMs() {
        return lastActivityMs;
    }

    public static void recordLoader(String loader) {
        if (loader == null || loader.isBlank()) return;
        String norm = loader.trim().toLowerCase(Locale.ROOT);
        if ("neoforge".equals(norm) || "forge".equals(norm)) {
            lastLoaderDetected = norm;
            return;
        }
        if ("fabric".equals(norm) && ("unknown".equals(lastLoaderDetected) || "vanilla".equals(lastLoaderDetected))) {
            lastLoaderDetected = "fabric";
            return;
        }
        if ("unknown".equals(lastLoaderDetected)) {
            lastLoaderDetected = norm;
        }
    }

    public static void recordBrand(String brand) {
        if (brand == null) return;
        String trimmed = brand.trim();
        if (trimmed.isEmpty()) return;
        lastServerBrand = trimmed;
        String low = trimmed.toLowerCase(Locale.ROOT);
        if (low.contains("neoforge")) recordLoader("neoforge");
        else if (low.contains("forge") || low.contains("fml")) recordLoader("forge");
        else if (low.contains("fabric") || low.contains("quilt")) recordLoader("fabric");
        else if ("unknown".equals(lastLoaderDetected)) recordLoader("vanilla");
    }

    public static void recordSpoofedMods(int count) {
        if (count > lastSpoofedMods) lastSpoofedMods = count;
    }

    public static void recordSpoofedChannels(int count) {
        if (count > lastSpoofedChannels) lastSpoofedChannels = count;
    }

    public static String getLastLoaderDetected() {
        return lastLoaderDetected;
    }

    public static String getLastServerBrand() {
        return lastServerBrand;
    }

    public static int getLastSpoofedMods() {
        return lastSpoofedMods;
    }

    public static int getLastSpoofedChannels() {
        return lastSpoofedChannels;
    }

    public static Integer getCachedProtocol(String host) {
        if (host == null || host.isBlank()) return null;
        return VERSION_CACHE.get(host.trim().toLowerCase(Locale.ROOT));
    }

    private static Object invokeAccessor(Object target, String name) {
        try {
            Method m = target.getClass().getMethod(name);
            m.trySetAccessible();
            return m.invoke(target);
        } catch (Throwable t) {
            return "?" + name + ":" + t.getClass().getSimpleName();
        }
    }

    /**
     * Fabric LoginNetworking queries for mods that enforce their presence/version at login.
     * Returns raw query-answer bytes, or null when the query is not ours to answer.
     *  - automodpack:connect  (AutoModpack v5) -> JoinOutcome enum byte, 3 = CLIENT_REJECTED
     *  - modpack-checker:version_check (ModpackChecker) -> UTF string, "0.0.0" = dev version, always accepted
     */
    public static byte[] buildFabricLoginReply(Identifier id, byte[] raw, String host) {
        if (id == null) return null;
        String ns = id.getNamespace();
        String path = id.getPath();
        if ("automodpack".equals(ns) && "connect".equals(path)) {
            LOGGER.info("[ModSpoofer] AutoModpack v5 connect query from {} -> replying JoinOutcome=CLIENT_REJECTED (3)", host);
            return new byte[]{3};
        }
        if ("automodpack".equals(ns) && "handshake".equals(path)) {
            // AutoModpack v4 (verified against 4.0.7 HandshakeS2CPacket/handleHandshake):
            // server reads UTF JSON {"loaders":[...],"amVersion":"...","mcVersion":"..."} and checks
            // loader + AutoModpackProtocol.acceptsClient(serverVersion, clientVersion). Echoing the
            // server's own JSON satisfies both, after which the server either sends the pack address
            // (automodpack:data) or just continues login.
            LOGGER.info("[ModSpoofer] AutoModpack v4 handshake from {} (rawLen={}) -> echoing its HandshakePacket JSON: {}",
                    host, raw != null ? raw.length : -1, raw != null ? new String(raw, StandardCharsets.UTF_8) : "null");
            return raw;
        }
        if ("automodpack".equals(ns) && "data".equals(path)) {
            // After the handshake the server asks automodpack:data; the real client answers a UTF string
            // "false" (whole modpack installed) or "true" (not installed -> kick). Verified in 4.0.7
            // DataC2SPacket/DataS2CPacket: the server does readString(readableBytes()) even on an empty
            // (not-understood) answer, which is what produced the IndexOutOfBounds kick.
            LOGGER.info("[ModSpoofer] AutoModpack data query from {} -> replying \"false\" (modpack installed)", host);
            return utf("false");
        }
        if ("modpack-checker".equals(ns) && "version_check".equals(path)) {
            recordLoader("fabric");
            LOGGER.info("[ModSpoofer] ModpackChecker version_check from {} (rawLen={}) -> replying dev version 0.0.0", host, raw != null ? raw.length : -1);
            return utf("0.0.0");
        }
        if ("fabric-networking-api-v1".equals(ns) && "early_registration".equals(path)) {
            recordLoader("fabric");
            if (raw != null && raw.length > 0) {
                LOGGER.info("[ModSpoofer] Fabric early_registration from {} ({}B) -> echoing server channel list", host, raw.length);
                return raw;
            }
            return new byte[0];
        }
        if ("fabric".equals(ns) && "custom_ingredient_sync".equals(path)) {
            recordLoader("fabric");
            LOGGER.info("[ModSpoofer] Fabric custom_ingredient_sync from {} ({}B) -> echoing", host, raw != null ? raw.length : -1);
            return raw != null ? raw : new byte[0];
        }
        if ("forgeconfigapiport".equals(ns) && ("sync_configs".equals(path) || "modded_connection".equals(path))) {
            recordLoader("fabric");
            LOGGER.info("[ModSpoofer] ForgeConfigAPIPort {} from {} ({}B) -> empty ACK", path, host, raw != null ? raw.length : -1);
            return new byte[0];
        }
        if ("origins".equals(ns) && "handshake".equals(path)) {
            recordLoader("fabric");
            LOGGER.info("[ModSpoofer] Origins handshake from {} ({}B) -> empty ACK", host, raw != null ? raw.length : -1);
            return new byte[0];
        }
        return null;
    }

    private static byte[] utf(String s) {
        byte[] body = s.getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[body.length + 1];
        out[0] = (byte) body.length; // len < 128 for our literals -> single-byte VarInt
        System.arraycopy(body, 0, out, 1, body.length);
        return out;
    }

    public static String getSpoofedBrand() {
        return spoofedBrand;
    }

    public static boolean shouldHideOutgoingChannel(Identifier id) {
        if (id == null) return false;
        String ns = id.getNamespace().toLowerCase(Locale.ROOT);
        if (HIDDEN_NAMESPACES.contains(ns)) return true;
        return ns.startsWith("meteor") || ns.startsWith("viafabric") || ns.startsWith("mod-spoofer");
    }

    private static void loadConfig() {
        try {
            Path dir = configDir();
            Files.createDirectories(dir);
            Path cfg = dir.resolve("config.txt");
            if (!Files.isRegularFile(cfg)) {
                Files.writeString(cfg,
                        "# mod-spoofer config\n"
                                + "obfuscate=true\n"
                                + "brand=vanilla\n"
                                + "auto_retry_neoforge=true\n",
                        StandardCharsets.UTF_8);
                return;
            }
            for (String line : Files.readAllLines(cfg, StandardCharsets.UTF_8)) {
                String t = line.trim();
                if (t.isEmpty() || t.startsWith("#")) continue;
                int eq = t.indexOf('=');
                if (eq <= 0) continue;
                String k = t.substring(0, eq).trim().toLowerCase(Locale.ROOT);
                String v = t.substring(eq + 1).trim();
                if ("obfuscate".equals(k)) {
                    obfuscateEnabled = Boolean.parseBoolean(v);
                } else if ("fabric_echo".equals(k)) {
                    fabricEchoEnabled = Boolean.parseBoolean(v);
                } else if ("brand".equals(k) && !v.isEmpty()) {
                    spoofedBrand = v;
                } else if ("auto_retry_neoforge".equals(k)) {
                    NeoForgeAutoRetry.setEnabled(Boolean.parseBoolean(v));
                }
            }
        } catch (Throwable e) {
            LOGGER.warn("[ModSpoofer] Failed loading config.txt: {}", e.getMessage());
        }
    }

    public static void putQueryBytes(DiscardedQueryPayload payload, byte[] bytes) {
        if (payload != null && bytes != null) {
            QUERY_BYTES.put(payload, bytes);
            LOGGER.info("[ModSpoofer] Captured login query {} ({} bytes)", payload.id(), bytes.length);
        }
    }

    public static byte[] getQueryBytes(DiscardedQueryPayload payload) {
        return payload == null ? null : QUERY_BYTES.remove(payload);
    }

    /**
     * Extracts the raw bytes of any login custom-query payload.
     * Fabric API's networking layer rewrites server queries into FriendlyByteBufLoginQueryRequestPayload
     * (bypassing vanilla readUnknownPayload), so serializing via CustomQueryPayload.write is the
     * reliable path; DiscardedQueryPayload is fetched from the decode-time capture map instead.
     */
    public static byte[] extractPayloadBytes(CustomQueryPayload payload) {
        if (payload == null) return null;
        if (payload instanceof DiscardedQueryPayload d) return QUERY_BYTES.remove(d);
        ByteBuf tmp = Unpooled.buffer();
        try {
            FriendlyByteBuf fb = new FriendlyByteBuf(tmp);
            payload.write(fb);
            byte[] out = new byte[tmp.readableBytes()];
            tmp.readBytes(out);
            return out;
        } catch (Throwable t) {
            LOGGER.warn("[ModSpoofer] Failed extracting payload bytes from {}: {}", payload.getClass().getName(), t.toString());
            return null;
        } finally {
            if (tmp.refCnt() > 0) tmp.release();
        }
    }

    public static String hexPreview(byte[] data, int maxBytes) {
        if (data == null) return "null";
        int n = Math.min(data.length, maxBytes);
        StringBuilder sb = new StringBuilder(n * 2);
        for (int i = 0; i < n; i++) {
            sb.append(Character.forDigit((data[i] >> 4) & 0xF, 16));
            sb.append(Character.forDigit(data[i] & 0xF, 16));
        }
        if (data.length > maxBytes) sb.append("...");
        return sb.toString();
    }

    public static boolean isModLoginChannel(Identifier id) {
        if (id == null) return false;
        String ns = id.getNamespace();
        return "fml".equals(ns) || "forge".equals(ns) || "neoforge".equals(ns) || "fabric".equals(ns);
    }

    /**
     * Parses Forge FML2/FML3 `fml:loginwrapper` wrapping `fml:handshake` and returns a spoofed reply payload bytes.
     * - S2CModList (id 1) -> C2SModListReply (id 2) echoing every required mod, channel, and version.
     * - S2CRegistry (id 3) / S2CConfigData (id 4) / others -> C2SAcknowledge (id 99).
     */
    public static byte[] buildFmlReply(Identifier channelId, byte[] raw, String serverHost) {
        if (raw == null || raw.length == 0) {
            LOGGER.warn("[ModSpoofer] Empty raw payload for channel {} — cannot build FML reply", channelId);
            return null;
        }
        String ns = channelId.getNamespace();
        String path = channelId.getPath();

        if ("fml".equals(ns) && "loginwrapper".equals(path)) {
            FriendlyByteBuf in = new FriendlyByteBuf(Unpooled.wrappedBuffer(raw));
            try {
                Identifier innerChannel = in.readIdentifier();
                int innerLen = in.readVarInt();
                if (innerLen < 0 || innerLen > MAX_PAYLOAD_BYTES || innerLen > in.readableBytes()) {
                    LOGGER.warn("[ModSpoofer] Invalid fml:loginwrapper inner length: {}", innerLen);
                    return null;
                }
                byte[] innerBytes = new byte[innerLen];
                in.readBytes(innerBytes);

                if ("fml".equals(innerChannel.getNamespace()) && "handshake".equals(innerChannel.getPath())) {
                    return handleFmlHandshake(innerChannel, innerBytes, serverHost);
                }
                // Forge tracks every S2C login payload that needs a response by its transaction id in
                // HandshakeHandler.sentMessages, flat across channels. Replying on the mod's own channel
                // with handshake ACK (99) fails discriminator decoding there; answering as fml:handshake
                // C2SAcknowledge with the same transaction id clears that slot cleanly.
                LOGGER.info("[ModSpoofer] ACKing mod login packet on inner channel {} ({} bytes) via fml:handshake C2SAcknowledge",
                        innerChannel, innerBytes.length);
                return buildWrappedAck(FML_HANDSHAKE);
            } catch (Exception e) {
                LOGGER.warn("[ModSpoofer] Failed parsing fml:loginwrapper: {}", e.getMessage());
                return null;
            } finally {
                in.release();
            }
        }

        if ("fml".equals(ns) && "handshake".equals(path)) {
            return handleFmlHandshake(channelId, raw, serverHost);
        }

        LOGGER.info("[ModSpoofer] Ignoring mod login query channel: {} ({} bytes)", channelId, raw.length);
        return null;
    }

    /** Parsed synthetic reply for a login custom_query frame too large for the 1 MB client payload cap. */
    public record OversizedLoginReply(int transactionId, byte[] payload) {}

    /**
     * Fallback for login custom_query frames rejected by the 1,048,576-byte vanilla/Fabric payload limit
     * (e.g. a 459-mod pack's S2CRegistry snapshot of minecraft:item is ~1.85 MB). Reads only the envelope
     * from the raw frame and synthesizes the same wrapped reply the normal path would send.
     *
     * @param frame raw frame body (starting at the packet id, length prefix already stripped)
     */
    public static OversizedLoginReply parseOversizedLoginQuery(byte[] frame) {
        if (frame == null || frame.length < 8) return null;
        FriendlyByteBuf b = new FriendlyByteBuf(Unpooled.wrappedBuffer(frame));
        try {
            int packetId = b.readVarInt();
            int txId = b.readVarInt();
            Identifier channel = b.readIdentifier();
            if (!"fml".equals(channel.getNamespace()) || !"loginwrapper".equals(channel.getPath())) {
                return null;
            }
            Identifier inner = b.readIdentifier();
            int innerLen = b.readVarInt();
            int innerMsgId = b.readVarInt();
            byte[] reply;
            if ("fml".equals(inner.getNamespace()) && "handshake".equals(inner.getPath())) {
                if (innerMsgId == 1) {
                    LOGGER.warn("[ModSpoofer] Oversized S2CModList (tx={}, {} bytes) — cannot parse mod list, dropping", txId, frame.length);
                    return null;
                }
                if (innerMsgId == 2 || innerMsgId == 5 || innerMsgId == 6) {
                    LOGGER.info("[ModSpoofer] Oversized fml:handshake msgId={} (tx={}) needs no reply", innerMsgId, txId);
                    return null;
                }
                reply = wrapLoginPayload(inner, buildRawAck());
            } else {
                LOGGER.info("[ModSpoofer] Oversized mod login packet inner={} (tx={}, {} bytes) -> ACKing via fml:handshake C2SAcknowledge",
                        inner, txId, frame.length);
                reply = buildWrappedAck(FML_HANDSHAKE);
            }
            LOGGER.info("[ModSpoofer] Oversized login query tx={} packetId={} channel={} inner={} innerLen={} msgId={} -> synthesized ACK(99) reply ({} bytes)",
                    txId, packetId, channel, inner, innerLen, innerMsgId, reply.length);
            return new OversizedLoginReply(txId, reply);
        } catch (Throwable t) {
            LOGGER.warn("[ModSpoofer] Failed parsing oversized login query ({} bytes): {}", frame.length, t.toString());
            return null;
        } finally {
            b.release();
        }
    }

    private static byte[] handleFmlHandshake(Identifier innerChannel, byte[] innerBytes, String host) {
        FriendlyByteBuf buf = new FriendlyByteBuf(Unpooled.wrappedBuffer(innerBytes));
        try {
            int msgId = buf.readVarInt();
            if (msgId == 1) {
                // S2CModList
                int modCount = clampCount(buf.readVarInt(), 8192);
                List<String> mods = new ArrayList<>(modCount);
                for (int i = 0; i < modCount && buf.isReadable(); i++) {
                    mods.add(buf.readUtf(256));
                }

                Map<Identifier, String> channels = new LinkedHashMap<>();
                if (buf.isReadable()) {
                    int chanCount = clampCount(buf.readVarInt(), 8192);
                    for (int i = 0; i < chanCount && buf.isReadable(); i++) {
                        Identifier ch = buf.readIdentifier();
                        String ver = buf.readUtf(256);
                        channels.put(ch, ver);
                    }
                }

                List<Identifier> registries = new ArrayList<>();
                if (buf.isReadable()) {
                    int regCount = clampCount(buf.readVarInt(), 8192);
                    for (int i = 0; i < regCount && buf.isReadable(); i++) {
                        registries.add(buf.readIdentifier());
                    }
                }

                // Merge server-requested mods with Modrinth/CurseForge modpack profile mods (deduped, never leaking hidden client mods)
                LinkedHashSet<String> mergedMods = new LinkedHashSet<>(mods);
                List<String> packMods = ModpackProfileResolver.loadProfileModIds(host);
                for (String pm : packMods) {
                    if (mergedMods.size() >= 4096) break;
                    mergedMods.add(pm);
                }
                List<String> finalMods = new ArrayList<>(mergedMods);

                LOGGER.info("[ModSpoofer] Server {} requested {} mod(s) + {} pack mod(s) -> SPOOFING {} mod(s), {} channel(s), {} registr(ies)",
                        host, mods.size(), packMods.size(), finalMods.size(), channels.size(), registries.size());
                if (matchesActiveHost(host)) {
                    recordLoader("forge");
                    recordSpoofedMods(finalMods.size());
                    recordSpoofedChannels(channels.size());
                }
                saveSpoofLog(host, finalMods, channels, registries);

                ByteBuf replyInner = Unpooled.buffer();
                FriendlyByteBuf w = new FriendlyByteBuf(replyInner);
                try {
                    w.writeVarInt(2); // C2SModListReply
                    w.writeVarInt(finalMods.size());
                    for (String m : finalMods) {
                        w.writeUtf(m);
                    }
                    w.writeVarInt(channels.size());
                    for (Map.Entry<Identifier, String> e : channels.entrySet()) {
                        w.writeIdentifier(e.getKey());
                        w.writeUtf(e.getValue());
                    }
                    // Empty client registry markers map (matches server cleanly without claiming mismatched hashes)
                    w.writeVarInt(0);

                    byte[] innerOut = new byte[replyInner.readableBytes()];
                    replyInner.readBytes(innerOut);
                    return wrapLoginPayload(innerChannel, innerOut);
                } finally {
                    replyInner.release();
                }
            }

            if (msgId == 3 || msgId == 4) {
                // S2CRegistry (3), S2CConfigData (4) -> C2SAcknowledge (99)
                LOGGER.info("[ModSpoofer] fml:handshake msgId={} from {} -> sending C2SAcknowledge(99)", msgId, host);
                return buildWrappedAck(innerChannel);
            }
            if (msgId == 2 || msgId == 5 || msgId == 6) {
                // S2CModData (5) / S2CChannelMismatchData (6) need no reply from a Forge client
                LOGGER.info("[ModSpoofer] fml:handshake msgId={} from {} -> no reply expected", msgId, host);
                return null;
            }
            LOGGER.info("[ModSpoofer] fml:handshake unknown msgId={} from {} -> sending C2SAcknowledge(99)", msgId, host);
            return buildWrappedAck(innerChannel);
        } catch (Exception e) {
            LOGGER.warn("[ModSpoofer] Error handling fml:handshake: {}", e.getMessage());
            return buildWrappedAck(innerChannel);
        } finally {
            buf.release();
        }
    }

    private static byte[] buildRawAck() {
        ByteBuf buf = Unpooled.buffer(4);
        try {
            new FriendlyByteBuf(buf).writeVarInt(99);
            byte[] out = new byte[buf.readableBytes()];
            buf.readBytes(out);
            return out;
        } finally {
            buf.release();
        }
    }

    private static byte[] buildWrappedAck(Identifier innerChannel) {
        return wrapLoginPayload(innerChannel, buildRawAck());
    }

    private static byte[] wrapLoginPayload(Identifier innerChannel, byte[] inner) {
        ByteBuf out = Unpooled.buffer(inner.length + 64);
        try {
            FriendlyByteBuf w = new FriendlyByteBuf(out);
            w.writeIdentifier(innerChannel);
            w.writeVarInt(inner.length);
            w.writeBytes(inner);
            byte[] bytes = new byte[out.readableBytes()];
            out.readBytes(bytes);
            return bytes;
        } finally {
            out.release();
        }
    }

    private static int clampCount(int n, int max) {
        if (n < 0) return 0;
        return Math.min(n, max);
    }

    private static Path configDir() {
        return FabricLoader.getInstance().getConfigDir().resolve(MOD_ID);
    }

    private static Path bridgeDir() {
        return FabricLoader.getInstance().getConfigDir().resolve("neoforge-bridge");
    }

    private static void saveSpoofLog(String host, List<String> mods, Map<Identifier, String> channels, List<Identifier> registries) {
        try {
            String safe = (host == null || host.isBlank() ? "default" : host)
                    .replaceAll("[^a-zA-Z0-9._-]", "_");
            Path dir = configDir();
            Files.createDirectories(dir);
            StringBuilder sb = new StringBuilder();
            sb.append("# Spoofed Forge FML mod list for ").append(host).append('\n');
            sb.append("mods=").append(mods.size()).append('\n');
            for (String m : mods) {
                sb.append("mod:").append(m).append('\n');
            }
            sb.append("channels=").append(channels.size()).append('\n');
            for (Map.Entry<Identifier, String> e : channels.entrySet()) {
                sb.append("channel:").append(e.getKey()).append('=').append(e.getValue()).append('\n');
            }
            sb.append("registries=").append(registries.size()).append('\n');
            for (Identifier r : registries) {
                sb.append("registry:").append(r).append('\n');
            }
            Files.writeString(dir.resolve("last_spoofed_" + safe + ".txt"), sb.toString(), StandardCharsets.UTF_8);
        } catch (Throwable e) {
            LOGGER.warn("[ModSpoofer] Failed saving spoof log: {}", e.getMessage());
        }
    }

    private static void loadVersionCache() {
        Path file = configDir().resolve("versions.txt");
        if (!Files.isRegularFile(file)) return;
        try {
            for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                String t = line.trim();
                if (t.isEmpty() || t.startsWith("#")) continue;
                int eq = t.indexOf('=');
                if (eq <= 0) continue;
                String host = t.substring(0, eq).trim().toLowerCase(Locale.ROOT);
                int proto = Integer.parseInt(t.substring(eq + 1).trim());
                if (proto >= 4 && proto <= 1000) {
                    VERSION_CACHE.put(host, proto);
                }
            }
        } catch (Exception e) {
            LOGGER.warn("[ModSpoofer] Failed loading version cache: {}", e.getMessage());
        }
    }

    public static void cacheVersion(String host, int protocol) {
        if (host == null || host.isBlank() || protocol < 4 || protocol > 1000) return;
        String key = host.trim().toLowerCase(Locale.ROOT);
        VERSION_CACHE.put(key, protocol);
        try {
            Path dir = configDir();
            Files.createDirectories(dir);
            StringBuilder sb = new StringBuilder("# Cached host=protocol mappings\n");
            VERSION_CACHE.entrySet().stream()
                    .sorted(Map.Entry.comparingByKey())
                    .forEach(e -> sb.append(e.getKey()).append('=').append(e.getValue()).append('\n'));
            Files.writeString(dir.resolve("versions.txt"), sb.toString(), StandardCharsets.UTF_8);
        } catch (IOException ignored) {
        }
    }

    public static void pollTargetVersionFile() {
        try {
            Path file = bridgeDir().resolve("target_version.txt");
            if (!Files.isRegularFile(file)) return;
            String raw = Files.readString(file, StandardCharsets.UTF_8).trim();
            Files.deleteIfExists(file);
            if (raw.isEmpty()) return;

            String host = null;
            int proto;
            int bar = raw.indexOf('|');
            if (bar > 0) {
                host = raw.substring(0, bar).trim();
                proto = Integer.parseInt(raw.substring(bar + 1).trim());
            } else {
                proto = Integer.parseInt(raw);
            }
            if (proto >= 4 && proto <= 1000) {
                if (host != null && !host.isBlank()) {
                    cacheVersion(host, proto);
                }
                applyViaProtocol(proto);
            }
        } catch (Exception e) {
            LOGGER.warn("[ModSpoofer] Invalid target_version.txt: {}", e.getMessage());
        }
    }

    public static void prepareProtocolForHost(String host, int port) {
        if (host == null || host.isBlank()) return;
        String key = host.trim().toLowerCase(Locale.ROOT);
        Integer cached = VERSION_CACHE.get(key);
        if (cached != null) {
            applyViaProtocol(cached);
            return;
        }
        // Quick synchronous probe isn't safe on render thread if host hangs; run async so next connect / retry has it cached.
        if (DETECTING_HOSTS.add(key)) {
            Thread t = new Thread(() -> {
                try {
                    int proto = probeSlpProtocol(host, port > 0 ? port : 25565, 1800);
                    if (proto >= 4 && proto <= 1000) {
                        cacheVersion(key, proto);
                        applyViaProtocol(proto);
                        LOGGER.info("[ModSpoofer] Auto-detected {}:{} protocol={}", host, port, proto);
                    }
                } finally {
                    DETECTING_HOSTS.remove(key);
                }
            }, "mod-spoofer-slp-" + key);
            t.setDaemon(true);
            t.start();
        }
    }

    public static boolean applyViaProtocol(int protocol) {
        if (protocol < 4 || protocol > 1000) return false;
        try {
            if (!viaInitialized) {
                viaInitialized = true;
                if (!FabricLoader.getInstance().isModLoaded("viafabricplus")) {
                    return false;
                }
                Class<?> vfpImplClass = Class.forName("com.viaversion.viafabricplus.ViaFabricPlusImpl");
                Object vfp = vfpImplClass.getMethod("impl").invoke(null);
                Object pt = vfp.getClass().getMethod("protocolTranslation").invoke(vfp);
                Class<?> pvClass = Class.forName("com.viaversion.viaversion.api.protocol.version.ProtocolVersion");
                viaSetTargetVersion = pt.getClass().getMethod("setTargetVersion", pvClass, boolean.class);
                protocolGetById = pvClass.getMethod("getProtocol", int.class);
                protocolIsKnown = pvClass.getMethod("isKnown");
                protocolGetName = pvClass.getMethod("getName");
                viaTranslator = pt;
            }
            if (viaTranslator == null || viaSetTargetVersion == null || protocolGetById == null) {
                return false;
            }
            Object pv = protocolGetById.invoke(null, protocol);
            if (pv == null) return false;
            boolean known = Boolean.TRUE.equals(protocolIsKnown.invoke(pv));
            if (!known) {
                LOGGER.warn("[ModSpoofer] ViaFabricPlus does not recognize protocol {}", protocol);
                return false;
            }
            viaSetTargetVersion.invoke(viaTranslator, pv, false);
            LOGGER.info("[ModSpoofer] Switched ViaFabricPlus targetVersion -> {} (protocol {})",
                    protocolGetName.invoke(pv), protocol);
            return true;
        } catch (Throwable t) {
            LOGGER.warn("[ModSpoofer] Failed switching ViaFabricPlus version: {}", t.getMessage());
            return false;
        }
    }

    public static int probeSlpProtocol(String host, int port, int timeoutMs) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress(host, port), timeoutMs);
            s.setSoTimeout(timeoutMs);
            DataOutputStream out = new DataOutputStream(s.getOutputStream());
            DataInputStream in = new DataInputStream(s.getInputStream());

            java.io.ByteArrayOutputStream hs = new java.io.ByteArrayOutputStream();
            writeVarInt(hs, 0x00);
            writeVarInt(hs, 767);
            byte[] hb = host.getBytes(StandardCharsets.UTF_8);
            writeVarInt(hs, hb.length);
            hs.write(hb);
            hs.write((port >> 8) & 0xFF);
            hs.write(port & 0xFF);
            writeVarInt(hs, 1);
            byte[] hsBytes = hs.toByteArray();
            writeVarInt(out, hsBytes.length);
            out.write(hsBytes);
            writeVarInt(out, 1);
            out.writeByte(0x00);
            out.flush();

            int pktLen = readVarInt(in);
            if (pktLen <= 0 || pktLen > MAX_PAYLOAD_BYTES) return -1;
            int pktId = readVarInt(in);
            if (pktId != 0x00) return -1;
            int jsonLen = readVarInt(in);
            if (jsonLen <= 0 || jsonLen > MAX_PAYLOAD_BYTES) return -1;
            byte[] jsonBytes = new byte[jsonLen];
            in.readFully(jsonBytes);
            String json = new String(jsonBytes, StandardCharsets.UTF_8);
            int idx = json.indexOf("\"protocol\"");
            if (idx < 0) return -1;
            int colon = json.indexOf(':', idx);
            if (colon < 0) return -1;
            int p = colon + 1;
            while (p < json.length() && Character.isWhitespace(json.charAt(p))) p++;
            int start = p;
            if (p < json.length() && json.charAt(p) == '-') p++;
            while (p < json.length() && Character.isDigit(json.charAt(p))) p++;
            if (p == start) return -1;
            return Integer.parseInt(json.substring(start, p));
        } catch (Exception e) {
            return -1;
        }
    }

    private static void writeVarInt(java.io.OutputStream out, int value) throws IOException {
        int v = value;
        while ((v & ~0x7F) != 0) {
            out.write((v & 0x7F) | 0x80);
            v >>>= 7;
        }
        out.write(v);
    }

    private static int readVarInt(DataInputStream in) throws IOException {
        int numRead = 0;
        int result = 0;
        byte read;
        do {
            read = in.readByte();
            int value = (read & 0x7F);
            result |= (value << (7 * numRead));
            numRead++;
            if (numRead > 5) throw new IOException("VarInt too big");
        } while ((read & 0x80) != 0);
        return result;
    }
}
