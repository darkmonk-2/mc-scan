package com.rei.modspoofer.mixin;

import com.rei.modspoofer.ModSpooferClient;
import io.netty.channel.ChannelFutureListener;
import net.minecraft.network.Connection;
import net.minecraft.network.protocol.Packet;
import net.minecraft.network.protocol.common.ServerboundCustomPayloadPacket;
import net.minecraft.network.protocol.common.custom.BrandPayload;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.resources.Identifier;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

@Mixin(Connection.class)
public abstract class ConnectionSendMixin {
    @Shadow
    public abstract void send(Packet<?> packet, ChannelFutureListener listener, boolean flush);

    @Inject(method = "send(Lnet/minecraft/network/protocol/Packet;Lio/netty/channel/ChannelFutureListener;Z)V", at = @At("HEAD"), cancellable = true)
    private void modSpoofer$hideClientModChannels(
            Packet<?> packet,
            ChannelFutureListener listener,
            boolean flush,
            CallbackInfo ci
    ) {
        if (!ModSpooferClient.isObfuscateEnabled()) return;
        if (!(packet instanceof ServerboundCustomPayloadPacket scp)) return;
        CustomPacketPayload payload = scp.payload();
        if (payload == null) return;

        // Rewrite minecraft:brand if it leaks "fabric"
        if (payload instanceof BrandPayload bp) {
            String targetBrand = ModSpooferClient.getSpoofedBrand();
            if (!targetBrand.equals(bp.brand())) {
                ci.cancel();
                this.send(new ServerboundCustomPayloadPacket(new BrandPayload(targetBrand)), listener, flush);
            }
            return;
        }

        Identifier id = payload.type().id();
        if (ModSpooferClient.shouldHideOutgoingChannel(id)) {
            ModSpooferClient.LOGGER.debug("[ModSpoofer] Dropped outgoing hidden mod channel: {}", id);
            ci.cancel();
            return;
        }
        if (ModSpooferClient.isFabricEchoEnabled() && "c".equals(id.getNamespace())) {
            CustomPacketPayload echoed = null;
            if ("register".equals(id.getPath())) {
                CustomPacketPayload serverRegister = ModSpooferClient.getFabricServerRegister();
                if (serverRegister != null && serverRegister != payload) echoed = serverRegister;
            } else if ("version".equals(id.getPath())) {
                CustomPacketPayload serverVersion = ModSpooferClient.getFabricServerVersion();
                if (serverVersion != null && serverVersion != payload) echoed = serverVersion;
            }
            if (echoed != null) {
                ModSpooferClient.LOGGER.info("[ModSpoofer] Echoing server {} back to server ({} -> {}) instead of client's own payload",
                        id, payload.getClass().getSimpleName(), echoed.getClass().getSimpleName());
                ci.cancel();
                this.send(new ServerboundCustomPayloadPacket(echoed), listener, flush);
                return;
            }
        }
        String ns = id.getNamespace();
        if ("neoforge".equals(ns) || "c".equals(ns) || "owo".equals(ns) || "glitchcore".equals(ns)) {
            ModSpooferClient.LOGGER.info("[ModSpoofer] OUT CustomPayload: {} ({})", id, payload.getClass().getSimpleName());
        }
    }
}
