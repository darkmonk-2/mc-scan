package com.rei.modspoofer.mixin;

import com.rei.modspoofer.ModSpooferClient;
import com.rei.modspoofer.ModpackProfileResolver;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.client.gui.screens.Screen;
import net.minecraft.client.multiplayer.ServerData;
import net.minecraft.client.multiplayer.TransferState;
import net.minecraft.client.multiplayer.resolver.ServerAddress;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

@Mixin(ConnectScreen.class)
public abstract class ConnectScreenMixin {
    @Inject(method = "startConnecting", at = @At("HEAD"))
    private static void modSpoofer$autoVersionOnConnect(
            Screen screen,
            Minecraft mc,
            ServerAddress address,
            ServerData data,
            boolean quickPlay,
            TransferState transferState,
            CallbackInfo ci
    ) {
        ModSpooferClient.pollTargetVersionFile();
        if (address != null) {
            ModSpooferClient.prepareProtocolForHost(address.getHost(), address.getPort());
            String label = data != null ? data.name : null;
            if (label != null && !label.isBlank()) {
                ModpackProfileResolver.ensureProfileAsync(address.getHost(), label);
            }
        }
    }
}
