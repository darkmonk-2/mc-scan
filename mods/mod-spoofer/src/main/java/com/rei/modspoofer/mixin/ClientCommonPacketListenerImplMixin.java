package com.rei.modspoofer.mixin;

import com.rei.modspoofer.AutoReconBot;
import com.rei.modspoofer.ModpackProfileResolver;
import com.rei.modspoofer.ModSpooferClient;
import com.rei.modspoofer.NeoForgeAutoRetry;
import net.minecraft.client.multiplayer.ClientCommonPacketListenerImpl;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.network.DisconnectionDetails;
import net.minecraft.network.protocol.Packet;
import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.Unique;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

@Mixin(ClientCommonPacketListenerImpl.class)
public abstract class ClientCommonPacketListenerImplMixin {
    @Shadow
    @Final
    protected ServerData serverData;

    @Unique
    private static final Map<String, AtomicInteger> PACKET_ERROR_COUNTS = new ConcurrentHashMap<>();

    /**
     * ViaFabricPlus translation from modded 1.20.1/1.21.1 servers produces packets that the
     * 26.2 client cannot apply (missing modded registries in UpdateTags, shifted entity data
     * indices in SetEntityData, rewriter failures inside bundles). Vanilla reacts by logging
     * "Failed to handle packet ..., disconnecting" and dropping the whole session. Skip the
     * broken packet instead so the connection and the scan survive.
     */
    @Inject(method = "onPacketError", at = @At("HEAD"), cancellable = true)
    private void modSpoofer$suppressTranslatedPacketErrors(Packet<?> packet, Exception exception, CallbackInfo ci) {
        String pkt = packet != null ? packet.getClass().getSimpleName() : "null";
        String msg = exception != null ? String.valueOf(exception.getMessage()) : "null";
        String key = pkt + ":" + (exception != null ? exception.getClass().getSimpleName() : "null");
        int n = PACKET_ERROR_COUNTS.computeIfAbsent(key, k -> new AtomicInteger()).incrementAndGet();
        if (n <= 3) {
            ModSpooferClient.LOGGER.warn("[ModSpoofer] Suppressed packet-handling error for {} (x{}): {}: {}",
                    pkt, n, exception != null ? exception.getClass().getSimpleName() : "null", msg);
        }
        ci.cancel();
    }

    @Inject(method = "onDisconnect", at = @At("HEAD"))
    private void modSpoofer$onConfigOrPlayDisconnect(DisconnectionDetails details, CallbackInfo ci) {
        String reason = (details != null && details.reason() != null)
                ? details.reason().getString()
                : "disconnected";
        String host = this.serverData != null ? this.serverData.ip : null;
        if (host != null) {
            String hostOnly = host.contains(":") ? host.substring(0, host.indexOf(':')) : host;
            ModpackProfileResolver.learnMissingModsForHost(hostOnly, reason);
            NeoForgeAutoRetry.onConfigDisconnect(host, reason);
        }
        AutoReconBot.notifyDisconnect(reason);
    }
}
