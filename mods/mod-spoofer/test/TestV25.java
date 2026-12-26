import com.rei.modspoofer.AutoReconBot;
import com.rei.modspoofer.ModSpooferClient;
import com.rei.modspoofer.NeoForgeAutoRetry;
import net.minecraft.resources.Identifier;

import java.util.Arrays;

public class TestV25 {
    private static void eq(Object actual, Object expected, String name) {
        if (!java.util.Objects.equals(actual, expected)) {
            throw new AssertionError(name + ": expected=" + expected + " actual=" + actual);
        }
        System.out.println("[PASS] " + name);
    }

    private static void ok(boolean cond, String name) {
        if (!cond) throw new AssertionError(name);
        System.out.println("[PASS] " + name);
    }

    public static void main(String[] args) {
        ModSpooferClient.resetConnectionTelemetry();
        eq(ModSpooferClient.getLastLoaderDetected(), "unknown", "initial loader unknown");

        // Test brand + loader precedence
        ModSpooferClient.recordBrand("Paper (Velocity)");
        eq(ModSpooferClient.getLastLoaderDetected(), "vanilla", "paper brand -> vanilla");
        ModSpooferClient.recordBrand("neoforge");
        eq(ModSpooferClient.getLastLoaderDetected(), "neoforge", "neoforge overrides vanilla");

        ModSpooferClient.resetConnectionTelemetry();
        byte[] earlySample = new byte[]{0x02, 0x05, 'a', 'b', 'c', ':', 'd'};
        byte[] earlyReply = ModSpooferClient.buildFabricLoginReply(
                Identifier.fromNamespaceAndPath("fabric-networking-api-v1", "early_registration"),
                earlySample, "test.local");
        ok(Arrays.equals(earlyReply, earlySample), "fabric early_registration echoes channel list");
        eq(ModSpooferClient.getLastLoaderDetected(), "fabric", "early_registration marks fabric");

        byte[] ingSample = new byte[]{0x01};
        byte[] ingReply = ModSpooferClient.buildFabricLoginReply(
                Identifier.fromNamespaceAndPath("fabric", "custom_ingredient_sync"),
                ingSample, "test.local");
        ok(Arrays.equals(ingReply, ingSample), "fabric custom_ingredient_sync echoes");

        byte[] cfgAck = ModSpooferClient.buildFabricLoginReply(
                Identifier.fromNamespaceAndPath("forgeconfigapiport", "sync_configs"),
                new byte[]{1, 2, 3}, "test.local");
        ok(cfgAck != null && cfgAck.length == 0, "forgeconfigapiport sync_configs empty ACK");

        byte[] moddedAck = ModSpooferClient.buildFabricLoginReply(
                Identifier.fromNamespaceAndPath("forgeconfigapiport", "modded_connection"),
                new byte[0], "test.local");
        ok(moddedAck != null && moddedAck.length == 0, "forgeconfigapiport modded_connection empty ACK");

        byte[] originsAck = ModSpooferClient.buildFabricLoginReply(
                Identifier.fromNamespaceAndPath("origins", "handshake"),
                new byte[0], "test.local");
        ok(originsAck != null && originsAck.length == 0, "origins handshake empty ACK");

        byte[] amConnect = ModSpooferClient.buildFabricLoginReply(
                Identifier.fromNamespaceAndPath("automodpack", "connect"),
                new byte[0], "test.local");
        ok(amConnect != null && amConnect.length == 1 && amConnect[0] == 3, "automodpack connect reply=3");

        byte[] mcChk = ModSpooferClient.buildFabricLoginReply(
                Identifier.fromNamespaceAndPath("modpack-checker", "version_check"),
                new byte[]{1}, "test.local");
        ok(mcChk != null && mcChk.length == 6 && mcChk[0] == 5, "modpack-checker replies 0.0.0");

        ModSpooferClient.recordSpoofedMods(42);
        ModSpooferClient.recordSpoofedChannels(188);
        AutoReconBot.ScanReport rep = new AutoReconBot.ScanReport();
        rep.address = "test.local:25565";
        rep.loaderDetected = ModSpooferClient.getLastLoaderDetected();
        rep.serverBrand = "fabric";
        rep.spoofedMods = ModSpooferClient.getLastSpoofedMods();
        rep.spoofedChannels = ModSpooferClient.getLastSpoofedChannels();
        String json = rep.toJson();
        ok(json.contains("\"loader_detected\":\"fabric\""), "JSON has loader_detected");
        ok(json.contains("\"server_brand\":\"fabric\""), "JSON has server_brand");
        ok(json.contains("\"spoofed_mods\":42"), "JSON has spoofed_mods");
        ok(json.contains("\"spoofed_channels\":188"), "JSON has spoofed_channels");

        // Verify neoforge overrides fabric (NeoForge 1.21.1 also sends c:register)
        ModSpooferClient.resetConnectionTelemetry();
        ModSpooferClient.recordLoader("fabric");
        eq(ModSpooferClient.getLastLoaderDetected(), "fabric", "fabric recorded");
        ModSpooferClient.recordBrand("neoforge");
        eq(ModSpooferClient.getLastLoaderDetected(), "neoforge", "neoforge overrides fabric");

        // Verify stale host filter
        ModSpooferClient.setActiveTargetHost("new.server:25565");
        ok(!ModSpooferClient.matchesActiveHost("old.server:25565"), "stale host rejected");
        ok(ModSpooferClient.matchesActiveHost("new.server:25565"), "active host accepted");
        ModSpooferClient.setActiveTargetHost(null);
        ok(ModSpooferClient.matchesActiveHost("any.server:25565"), "null active host accepts manual joins");

        ModSpooferClient.clearFabricCapture();
        ModSpooferClient.clearLoginQueryCache();
        ModSpooferClient.resetConnectionTelemetry();
        eq(ModSpooferClient.getLastSpoofedMods(), 0, "reset clears spoofed_mods");
        eq(ModSpooferClient.getLastLoaderDetected(), "unknown", "reset clears loader");

        NeoForgeAutoRetry.resetForTarget("host-a:25565");
        ok(!NeoForgeAutoRetry.isRetryScheduled(), "NeoForgeAutoRetry.resetForTarget clears scheduled retry");

        System.out.println("ALL_V25_TESTS_PASSED");
    }
}
