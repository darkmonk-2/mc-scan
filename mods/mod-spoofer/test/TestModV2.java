import com.rei.modspoofer.AutoReconBot;
import com.rei.modspoofer.ModSpooferClient;
import io.netty.buffer.Unpooled;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.resources.Identifier;
import java.io.*;
import java.lang.reflect.Method;
import java.net.*;
import java.nio.charset.StandardCharsets;

public class TestModV2 {
    static int passed = 0;
    static void ok(String s) { passed++; System.out.println("[PASS] " + s); }

    public static void main(String[] args) throws Exception {
        // 1. Obfuscation / hiding checks
        if (!ModSpooferClient.isObfuscateEnabled()) throw new AssertionError("obfuscate default must be true");
        if (!"vanilla".equals(ModSpooferClient.getSpoofedBrand())) throw new AssertionError("brand default must be vanilla");
        for (String ns : new String[]{"meteor-client", "meteor", "viafabricplus", "viaversion", "mod-spoofer", "neoforge-bridge", "fabric-registry-sync-v0"}) {
            if (!ModSpooferClient.shouldHideOutgoingChannel(Identifier.fromNamespaceAndPath(ns, "sync"))) {
                throw new AssertionError("must hide: " + ns);
            }
        }
        if (ModSpooferClient.shouldHideOutgoingChannel(Identifier.fromNamespaceAndPath("minecraft", "brand"))) {
            throw new AssertionError("must not hide minecraft:brand");
        }
        if (ModSpooferClient.shouldHideOutgoingChannel(Identifier.fromNamespaceAndPath("fml", "loginwrapper"))) {
            throw new AssertionError("must not hide fml:loginwrapper");
        }
        ok("mod obfuscation brand & outgoing channel filter");

        // 2. FML2 S2CModList never leaks client mods
        Identifier lw = Identifier.fromNamespaceAndPath("fml", "loginwrapper");
        Identifier hs = Identifier.fromNamespaceAndPath("fml", "handshake");
        FriendlyByteBuf inner = new FriendlyByteBuf(Unpooled.buffer());
        inner.writeVarInt(1);
        inner.writeVarInt(2);
        inner.writeUtf("create");
        inner.writeUtf("jei");
        inner.writeVarInt(1);
        inner.writeIdentifier(Identifier.fromNamespaceAndPath("create", "net"));
        inner.writeUtf("1.0");
        inner.writeVarInt(0);
        byte[] ib = new byte[inner.readableBytes()];
        inner.readBytes(ib);
        FriendlyByteBuf out = new FriendlyByteBuf(Unpooled.buffer());
        out.writeIdentifier(hs);
        out.writeVarInt(ib.length);
        out.writeBytes(ib);
        byte[] raw = new byte[out.readableBytes()];
        out.readBytes(raw);
        byte[] reply = ModSpooferClient.buildFmlReply(lw, raw, "srv.test");
        String replyStr = new String(reply, StandardCharsets.UTF_8);
        if (replyStr.contains("meteor") || replyStr.contains("viafabric") || replyStr.contains("mod-spoofer") || replyStr.contains("neoforge-bridge")) {
            throw new AssertionError("leaked hidden mod into FML reply!");
        }
        FriendlyByteBuf rb = new FriendlyByteBuf(Unpooled.wrappedBuffer(reply));
        rb.readIdentifier(); rb.readVarInt();
        if (rb.readVarInt() != 2 || rb.readVarInt() != 2) throw new AssertionError("bad FML reply");
        ok("FML2 spoof hides client mods and echoes only server mods");

        // 3. AutoReconBot block classifier + grief verdict (lavacast)
        AutoReconBot.ScanReport grief = new AutoReconBot.ScanReport();
        grief.address = "1.2.3.4:25565";
        grief.nonAirBlocks = 500;
        for (int i = 0; i < 45; i++) AutoReconBot.classifyBlock("lava", grief);
        for (int i = 0; i < 10; i++) AutoReconBot.classifyBlock("water", grief);
        for (int i = 0; i < 90; i++) AutoReconBot.classifyBlock("cobblestone", grief);
        for (int i = 0; i < 4; i++) AutoReconBot.classifyBlock("tnt", grief);
        for (int i = 0; i < 3; i++) AutoReconBot.classifyBlock("chest", grief);
        AutoReconBot.finalizeVerdict(grief);
        if (!"likely_griefed".equals(grief.griefVerdict) || !grief.playerBlocksNearSpawn || !grief.hasLife) {
            throw new AssertionError("bad grief verdict: " + grief.griefVerdict);
        }
        String json = grief.toJson();
        if (!json.contains("\"lavacast_pattern\"") || !json.contains("\"tnt(4)\"") || !json.contains("\"source\":\"ingame_bot\"")) {
            throw new AssertionError("bad json: " + json);
        }
        ok("AutoReconBot lavacast/TNT/player-block detection & JSONL");

        // 4. AutoReconBot void spawn
        AutoReconBot.ScanReport v = new AutoReconBot.ScanReport();
        v.nonAirBlocks = 0;
        AutoReconBot.finalizeVerdict(v);
        if (!"void".equals(v.griefVerdict) || v.hasLife) throw new AssertionError("void failed");
        ok("AutoReconBot void spawn detection");

        // 5. AutoReconBot clean world with mobs
        AutoReconBot.ScanReport c = new AutoReconBot.ScanReport();
        c.nonAirBlocks = 4000;
        c.entitiesTotal = 5;
        c.passiveMobs = 5;
        AutoReconBot.finalizeVerdict(c);
        if (!"clean".equals(c.griefVerdict) || !c.hasLife) throw new AssertionError("clean failed");
        ok("AutoReconBot clean world with mobs");

        // 6. ViaFabricPlus + ViaVersion reflection check
        Class<?> vfpImpl = Class.forName("com.viaversion.viafabricplus.ViaFabricPlusImpl");
        Class<?> ptImpl = Class.forName("com.viaversion.viafabricplus.protocoltranslator.ProtocolTranslationImpl");
        Class<?> pvClass = Class.forName("com.viaversion.viaversion.api.protocol.version.ProtocolVersion");
        ptImpl.getMethod("setTargetVersion", pvClass, boolean.class);
        Method mGet = pvClass.getMethod("getProtocol", int.class);
        Object pv = mGet.invoke(null, 763);
        if (!Boolean.TRUE.equals(pvClass.getMethod("isKnown").invoke(pv))) throw new AssertionError("763 unknown");
        ok("ViaFabricPlus reflection verified (763=" + pvClass.getMethod("getName").invoke(pv) + ")");

        // 7. New Mixin bytecode target check (Connection.send, ClientBrandRetriever.getClientModName)
        net.minecraft.network.Connection.class.getMethod(
                "send",
                net.minecraft.network.protocol.Packet.class,
                io.netty.channel.ChannelFutureListener.class,
                boolean.class
        );
        net.minecraft.client.ClientBrandRetriever.class.getMethod("getClientModName");
        ok("new Mixin targets verified (Connection.send + ClientBrandRetriever.getClientModName)");

        System.out.println("\nALL " + passed + " V2 TESTS PASSED");
    }
}