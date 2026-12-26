package com.rei.modspoofer;

import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.protocol.login.custom.CustomQueryAnswerPayload;

public final class RawQueryAnswerPayload implements CustomQueryAnswerPayload {
    private final byte[] bytes;

    public RawQueryAnswerPayload(byte[] bytes) {
        this.bytes = bytes != null ? bytes : new byte[0];
    }

    @Override
    public void write(FriendlyByteBuf buf) {
        buf.writeBytes(this.bytes);
    }
}
