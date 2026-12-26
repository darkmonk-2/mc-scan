package com.rei.modspoofer;

import net.fabricmc.loader.api.FabricLoader;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.client.gui.screens.TitleScreen;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.client.multiplayer.resolver.ServerAddress;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;

/**
 * Automatically retries connecting when a NeoForge server disconnects with
 * "Incompatible client! Please use NeoForge ..." and `neoforge-bridge` just updated
 * `config/neoforge-bridge/<host>.txt` (missing channels, phase, direction, or version).
 * Converges through the entire negotiation cycle without manual reconnect clicking.
 */
public final class NeoForgeAutoRetry {
    private static final int MAX_RETRIES = 8;
    private static final long RETRY_DELAY_MS = 650L;

    private static volatile boolean enabled = true;
    private static volatile String pendingHost = null;
    private static volatile long retryAtMs = 0L;
    private static volatile String lastHost = null;
    private static volatile int attemptCount = 0;
    private static volatile String lastProfileHash = null;

    public static void setEnabled(boolean val) {
        enabled = val;
    }

    public static boolean isEnabled() {
        return enabled;
    }

    public static void onJoinedWorld() {
        attemptCount = 0;
        pendingHost = null;
        lastProfileHash = null;
    }

    public static void resetForTarget(String target) {
        String norm = target == null ? null : target.trim().toLowerCase(Locale.ROOT);
        if (norm == null || !norm.equals(lastHost)) {
            lastHost = norm;
            attemptCount = 0;
            lastProfileHash = null;
        }
        pendingHost = null;
        retryAtMs = 0L;
    }

    public static boolean onConfigDisconnect(String host, String reason) {
        if (!enabled || host == null || host.isBlank() || reason == null) {
            return false;
        }
        String low = reason.toLowerCase(Locale.ROOT);
        boolean isNeoForgeIncompat = low.contains("incompatible client") && low.contains("neoforge");
        if (!isNeoForgeIncompat) {
            return false;
        }

        String norm = host.trim().toLowerCase(Locale.ROOT);
        if (!norm.equals(lastHost)) {
            lastHost = norm;
            attemptCount = 0;
            lastProfileHash = null;
        }
        if (attemptCount >= MAX_RETRIES) {
            ModSpooferClient.LOGGER.warn("[ModSpoofer] Reached max NeoForge auto-retries ({}) for {}", MAX_RETRIES, host);
            return false;
        }

        String hostOnly = norm.contains(":") ? norm.substring(0, norm.indexOf(':')) : norm;
        String currentContent = readBridgeProfile(hostOnly);
        String newHash = Integer.toHexString(currentContent.hashCode()) + ":" + currentContent.length();

        // Only retry if neoforge-bridge actually updated the profile (new channels/phase/flow/version).
        if (newHash.equals(lastProfileHash)) {
            ModSpooferClient.LOGGER.info("[ModSpoofer] NeoForge profile for {} unchanged after disconnect; stopping auto-retry.", host);
            return false;
        }

        lastProfileHash = newHash;
        attemptCount++;
        pendingHost = host.trim();
        retryAtMs = System.currentTimeMillis() + RETRY_DELAY_MS;
        ModSpooferClient.LOGGER.info(
                "[ModSpoofer] Caught '{}' on {} -> profile updated, scheduling auto-retry {}/{} in {}ms",
                reason, host, attemptCount, MAX_RETRIES, RETRY_DELAY_MS
        );
        return true;
    }

    public static void tick(Minecraft mc) {
        if (mc == null) return;
        if (mc.level != null && mc.player != null) {
            if (attemptCount > 0 || pendingHost != null) {
                onJoinedWorld();
            }
            return;
        }
        String target = pendingHost;
        if (target == null) return;
        if (System.currentTimeMillis() < retryAtMs) return;

        pendingHost = null;
        if (AutoReconBot.isBusy()) {
            // AutoReconBot handles its own retry cycle using the freshly updated bridge profile.
            return;
        }
        try {
            ServerAddress addr = ServerAddress.parseString(target);
            ServerData data = new ServerData(target, target, ServerData.Type.OTHER);
            ModSpooferClient.prepareProtocolForHost(addr.getHost(), addr.getPort());
            ModSpooferClient.LOGGER.info("[ModSpoofer] Auto-reconnecting to {} (attempt {}/{})", target, attemptCount, MAX_RETRIES);
            ConnectScreen.startConnecting(new TitleScreen(), mc, addr, data, false, null);
        } catch (Throwable e) {
            ModSpooferClient.LOGGER.warn("[ModSpoofer] Auto-retry failed for {}: {}", target, e.getMessage());
        }
    }

    public static String readBridgeProfile(String hostOnly) {
        try {
            String safe = hostOnly.replaceAll("[^a-zA-Z0-9._-]", "_");
            Path f = FabricLoader.getInstance().getConfigDir()
                    .resolve("neoforge-bridge")
                    .resolve(safe + ".txt");
            if (!Files.isRegularFile(f)) return "";
            return Files.readString(f, StandardCharsets.UTF_8);
        } catch (Throwable e) {
            return "";
        }
    }

    public static boolean isRetryScheduled() {
        return pendingHost != null;
    }

    public static void resetForTests() {
        enabled = true;
        pendingHost = null;
        retryAtMs = 0L;
        lastHost = null;
        attemptCount = 0;
        lastProfileHash = null;
    }
}
