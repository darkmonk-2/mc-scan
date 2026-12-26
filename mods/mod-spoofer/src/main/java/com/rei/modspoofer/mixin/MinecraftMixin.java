package com.rei.modspoofer.mixin;

import com.rei.modspoofer.AutoReconBot;
import com.rei.modspoofer.ModSpooferClient;
import com.rei.modspoofer.NeoForgeAutoRetry;
import net.minecraft.client.Minecraft;
import net.minecraft.client.gui.screens.ConnectScreen;
import net.minecraft.client.gui.screens.LevelLoadingScreen;
import net.minecraft.client.gui.screens.Screen;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

@Mixin(Minecraft.class)
public abstract class MinecraftMixin {
    private int modSpoofer$tickCount = 0;
    private int modSpoofer$stuckJoinTicks = 0;

    @Inject(method = "tick", at = @At("HEAD"))
    private void modSpoofer$pollAndRecon(CallbackInfo ci) {
        this.modSpoofer$tickCount++;
        if ((this.modSpoofer$tickCount & 3) == 0) {
            ModSpooferClient.pollTargetVersionFile();
        }
        Minecraft mc = (Minecraft) (Object) this;
        NeoForgeAutoRetry.tick(mc);
        AutoReconBot.tick(mc);

        // Dismiss stuck "Joining world..." / ConnectScreen once world & player are actually loaded
        if (mc.level != null && mc.player != null && mc.gui != null) {
            Screen cur = mc.gui.screen();
            if (cur instanceof ConnectScreen || cur instanceof LevelLoadingScreen) {
                this.modSpoofer$stuckJoinTicks++;
                if (this.modSpoofer$stuckJoinTicks >= 30) {
                    this.modSpoofer$stuckJoinTicks = 0;
                    mc.gui.setScreen(null);
                    NeoForgeAutoRetry.onJoinedWorld();
                    ModSpooferClient.LOGGER.info(
                            "[ModSpoofer] Dismissed stuck {} -> world is ready!",
                            cur.getClass().getSimpleName()
                    );
                }
            } else {
                this.modSpoofer$stuckJoinTicks = 0;
            }
        } else {
            this.modSpoofer$stuckJoinTicks = 0;
        }
    }
}
