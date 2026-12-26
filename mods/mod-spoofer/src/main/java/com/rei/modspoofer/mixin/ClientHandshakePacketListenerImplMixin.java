package com.rei.modspoofer.mixin;

import com.rei.modspoofer.AutoReconBot;
import com.rei.modspoofer.ModSpooferClient;
import com.rei.modspoofer.ModpackProfileResolver;
import com.rei.modspoofer.RawQueryAnswerPayload;
import net.minecraft.client.multiplayer.ClientHandshakePacketListenerImpl;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.network.Connection;
import net.minecraft.network.DisconnectionDetails;
import net.minecraft.network.protocol.login.ClientboundCustomQueryPacket;
import net.minecraft.network.protocol.login.ServerboundCustomQueryAnswerPacket;
import net.minecraft.network.protocol.login.custom.CustomQueryPayload;
import net.minecraft.network.protocol.login.custom.DiscardedQueryPayload;
import net.minecraft.resources.Identifier;
import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

@Mixin(ClientHandshakePacketListenerImpl.class)
public abstract class ClientHandshakePacketListenerImplMixin {
    @Shadow
    @Final
    private Connection connection;

    @Shadow
    @Final
    private ServerData serverData;

    @Inject(method = "handleCustomQuery", at = @At("HEAD"), cancellable = true)
    private void modSpoofer$spoofModLoginQuery(ClientboundCustomQueryPacket packet, CallbackInfo ci) {
        CustomQueryPayload payload = packet.payload();
        Identifier id = payload != null ? payload.id() : null;
        String host = this.serverData != null ? this.serverData.ip : "unknown";
        if (!ModSpooferClient.matchesActiveHost(host)) {
            ModSpooferClient.LOGGER.info("[ModSpoofer] Ignoring stale login query tx={} from {} (active target moved on)", packet.transactionId(), host);
            ci.cancel();
            return;
        }
        ModSpooferClient.touchActivity();
        try {
            // Track active Netty channel via reflection on Connection? Connection.send works directly;
            // PacketDecoderMixin checks isActiveChannel().
            java.lang.reflect.Field f = Connection.class.getDeclaredField("channel");
            f.setAccessible(true);
            Object ch = f.get(this.connection);
            if (ch != null) ModSpooferClient.bindActiveChannel(ch);
        } catch (Throwable ignored) {
        }
        byte[] raw = ModSpooferClient.extractPayloadBytes(payload);
        ModSpooferClient.LOGGER.info("[ModSpoofer] CustomQuery tx={} host={} id={} payloadClass={} rawLen={} hex={}",
                packet.transactionId(), host, id, payload.getClass().getName(),
                raw != null ? raw.length : -1, ModSpooferClient.hexPreview(raw, 64));
        byte[] fabricReply = ModSpooferClient.buildFabricLoginReply(id, raw, host);
        if (fabricReply != null) {
            ModSpooferClient.LOGGER.info("[ModSpoofer] Replying Fabric mod login query tx={} channel={} replyLen={} replyHex={}",
                    packet.transactionId(), id, fabricReply.length, ModSpooferClient.hexPreview(fabricReply, 64));
            this.connection.send(new ServerboundCustomQueryAnswerPacket(
                    packet.transactionId(),
                    new RawQueryAnswerPayload(fabricReply)
            ));
            ci.cancel();
            return;
        }
        if (!ModSpooferClient.isModLoginChannel(id)) return;

        byte[] reply = ModSpooferClient.buildFmlReply(id, raw, host);
        if (reply == null) {
            ModSpooferClient.LOGGER.info("[ModSpoofer] No reply for tx={} channel={} (silent, matching Forge client behavior)",
                    packet.transactionId(), id);
            ci.cancel();
            return;
        }
        ModSpooferClient.LOGGER.info("[ModSpoofer] Replying tx={} channel={} rawLen={} replyLen={} replyHex={}",
                packet.transactionId(), id, raw != null ? raw.length : -1, reply.length,
                ModSpooferClient.hexPreview(reply, 64));

        this.connection.send(new ServerboundCustomQueryAnswerPacket(
                packet.transactionId(),
                new RawQueryAnswerPayload(reply)
        ));
        ci.cancel();
    }

    @Inject(method = "handleDisconnect", at = @At("HEAD"))
    private void modSpoofer$logLoginDisconnect(net.minecraft.network.protocol.login.ClientboundLoginDisconnectPacket packet, CallbackInfo ci) {
        String reason = packet != null && packet.reason() != null ? packet.reason().getString() : "disconnected";
        String host = this.serverData != null ? this.serverData.ip : "unknown";
        String hostOnly = host.contains(":") ? host.substring(0, host.indexOf(':')) : host;
        ModSpooferClient.LOGGER.info("[ModSpoofer] Login disconnect from {}: {}", host, reason);
        ModpackProfileResolver.learnMissingModsForHost(hostOnly, reason);
        AutoReconBot.notifyDisconnect(reason);
    }

    @Inject(method = "onDisconnect", at = @At("HEAD"))
    private void modSpoofer$onLoginDisconnect(DisconnectionDetails details, CallbackInfo ci) {
        String reason = (details != null && details.reason() != null)
                ? details.reason().getString()
                : "disconnected";
        String host = this.serverData != null ? this.serverData.ip : "unknown";
        String hostOnly = host.contains(":") ? host.substring(0, host.indexOf(':')) : host;
        ModpackProfileResolver.learnMissingModsForHost(hostOnly, reason);
        AutoReconBot.notifyDisconnect(reason);
    }
}
