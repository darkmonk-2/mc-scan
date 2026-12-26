package com.rei.modspoofer.mixin;

import com.rei.modspoofer.ModSpooferClient;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.protocol.login.ClientboundCustomQueryPacket;
import net.minecraft.network.protocol.login.custom.DiscardedQueryPayload;
import net.minecraft.resources.Identifier;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

@Mixin(ClientboundCustomQueryPacket.class)
public abstract class ClientboundCustomQueryPacketMixin {
    private static final int MAX_BYTES = 1024 * 1024;

    @Inject(method = "readUnknownPayload", at = @At("HEAD"), cancellable = true)
    private static void modSpoofer$captureQueryPayload(
            Identifier id,
            FriendlyByteBuf buf,
            CallbackInfoReturnable<DiscardedQueryPayload> cir
    ) {
        if (!ModSpooferClient.isModLoginChannel(id)) {
            return;
        }
        int len = buf.readableBytes();
        if (len < 0 || len > MAX_BYTES) {
            return;
        }
        byte[] bytes = new byte[len];
        buf.readBytes(bytes);
        DiscardedQueryPayload payload = new DiscardedQueryPayload(id);
        ModSpooferClient.putQueryBytes(payload, bytes);
        cir.setReturnValue(payload);
    }
}
