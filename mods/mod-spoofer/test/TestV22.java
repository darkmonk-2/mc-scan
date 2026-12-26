import com.rei.modspoofer.ModpackProfileResolver;
import java.util.List;
public class TestV22 {
    public static void main(String[] args) {
        List<String> r1 = ModpackProfileResolver.extractMissingModsFromReason("Mod rejections [FMLMod:twilightforest{4.3}, FMLMod:biomesoplenty{18.0}]");
        if (!r1.contains("twilightforest") || !r1.contains("biomesoplenty")) throw new AssertionError("r1=" + r1);
        System.out.println("[PASS] FMLMod rejection parse: " + r1);

        List<String> r2 = ModpackProfileResolver.extractMissingModsFromReason("Missing mods: create (0.5.1), jei (15.2), mekanism, meteor-client");
        if (!r2.contains("create") || !r2.contains("jei") || !r2.contains("mekanism") || r2.contains("meteor_client")) throw new AssertionError("r2=" + r2);
        System.out.println("[PASS] Missing mods list parse (filtered meteor): " + r2);

        List<String> r3 = ModpackProfileResolver.extractMissingModsFromReason("Incompatible mod set!\n - cobblemon 1.5.2\n - architectury@9.2.14\nPlease install mod 'cloth_config'");
        if (!r3.contains("cobblemon") || !r3.contains("architectury") || !r3.contains("cloth_config")) throw new AssertionError("r3=" + r3);
        System.out.println("[PASS] Multi-line NeoForge/Fabric kick parse: " + r3);

        List<String> r4 = ModpackProfileResolver.extractMissingModsFromReason("You are not whitelisted on this server!");
        if (!r4.isEmpty()) throw new AssertionError("r4 should be empty: " + r4);
        System.out.println("[PASS] Non-mod kick produces empty list");
    }
}