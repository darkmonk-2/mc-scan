import com.rei.modspoofer.ModpackProfileResolver;
import java.util.List;
public class TestPack {
    public static void main(String[] args) throws Exception {
        List<String> parsed = ModpackProfileResolver.parseProfileModIds("source=modrinth\nmod=create\nmod=meteor_client\nmod=jei\n");
        if (parsed.size() != 2 || !parsed.contains("create") || !parsed.contains("jei")) throw new AssertionError("parse failed: " + parsed);
        System.out.println("[PASS] parseProfileModIds (filtered meteor_client): " + parsed);
        List<String> live = ModpackProfileResolver.fetchModrinthPackMods("All The Horror Mods");
        if (live.size() < 20) throw new AssertionError("expected >=20 mods from Modrinth, got " + live.size());
        System.out.println("[PASS] live Java Modrinth fetch: " + live.size() + " mods, sample=" + live.subList(0, Math.min(8, live.size())));
    }
}