import com.rei.modspoofer.ModSpooferClient;
import com.rei.modspoofer.RawQueryAnswerPayload;
import io.netty.buffer.Unpooled;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.network.protocol.login.custom.DiscardedQueryPayload;
import net.minecraft.resources.Identifier;

import java.io.*;
import java.lang.reflect.Method;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.*;

public class TestModSpooferFull {
    static int passed = 0;

    static void ok(String name) {
        passed++;
        System.out.println("[PASS] " + name);
    }

    static byte[] buildWrapped(Identifier innerCh, byte[] inner) {
        FriendlyByteBuf b = new FriendlyByteBuf(Unpooled.buffer());
        b.writeIdentifier(innerCh);
        b.writeVarInt(inner.length);
        b.writeBytes(inner);
        byte[] out = new byte[b.readableBytes()];
        b.readBytes(out);
        b.release();
        return out;
    }

    public static void main(String[] args) throws Exception {
        Identifier lw = Identifier.fromNamespaceAndPath("fml", "loginwrapper");
        Identifier hs = Identifier.fromNamespaceAndPath("fml", "handshake");

        // 1. Channel filter checks
        if (!ModSpooferClient.isModLoginChannel(lw)) throw new AssertionError("fml:loginwrapper");
        if (!ModSpooferClient.isModLoginChannel(Identifier.fromNamespaceAndPath("forge", "test"))) throw new AssertionError("forge");
        if (!ModSpooferClient.isModLoginChannel(Identifier.fromNamespaceAndPath("neoforge", "test"))) throw new AssertionError("neoforge");
        if (!ModSpooferClient.isModLoginChannel(Identifier.fromNamespaceAndPath("fabric", "registry/sync"))) throw new AssertionError("fabric");
        if (ModSpooferClient.isModLoginChannel(Identifier.fromNamespaceAndPath("minecraft", "brand"))) throw new AssertionError("minecraft must be false");
        ok("isModLoginChannel filtering");

        // 2. Payload WeakHashMap capture + RawQueryAnswerPayload write
        DiscardedQueryPayload dp = new DiscardedQueryPayload(lw);
        byte[] sample = new byte[]{1, 2, 3, 4};
        ModSpooferClient.putQueryBytes(dp, sample);
        if (!Arrays.equals(ModSpooferClient.getQueryBytes(dp), sample)) throw new AssertionError("cache mismatch");
        FriendlyByteBuf wb = new FriendlyByteBuf(Unpooled.buffer());
        new RawQueryAnswerPayload(sample).write(wb);
        byte[] written = new byte[wb.readableBytes()];
        wb.readBytes(written);
        if (!Arrays.equals(written, sample)) throw new AssertionError("RawQueryAnswerPayload mismatch");
        ok("query payload capture & RawQueryAnswerPayload write");

        // 3. Large FML2 S2CModList (150 mods, 25 channels, 5 registries)
        FriendlyByteBuf inner = new FriendlyByteBuf(Unpooled.buffer());
        inner.writeVarInt(1); // S2CModList
        inner.writeVarInt(150);
        for (int i = 0; i < 150; i++) inner.writeUtf("mod_" + i);
        inner.writeVarInt(25);
        for (int i = 0; i < 25; i++) {
            inner.writeIdentifier(Identifier.fromNamespaceAndPath("mod_" + i, "net"));
            inner.writeUtf("1." + i);
        }
        inner.writeVarInt(5);
        for (int i = 0; i < 5; i++) inner.writeIdentifier(Identifier.fromNamespaceAndPath("minecraft", "reg_" + i));
        byte[] innerBytes = new byte[inner.readableBytes()];
        inner.readBytes(innerBytes);
        byte[] reply = ModSpooferClient.buildFmlReply(lw, buildWrapped(hs, innerBytes), "modpack.test");
        FriendlyByteBuf rb = new FriendlyByteBuf(Unpooled.wrappedBuffer(reply));
        if (!hs.equals(rb.readIdentifier())) throw new AssertionError("bad reply channel");
        int rlen = rb.readVarInt();
        if (rlen != rb.readableBytes()) throw new AssertionError("bad reply len");
        if (rb.readVarInt() != 2) throw new AssertionError("expected msgId 2");
        if (rb.readVarInt() != 150) throw new AssertionError("expected 150 mods");
        for (int i = 0; i < 150; i++) {
            if (!("mod_" + i).equals(rb.readUtf(64))) throw new AssertionError("mod mismatch at " + i);
        }
        if (rb.readVarInt() != 25) throw new AssertionError("expected 25 channels");
        for (int i = 0; i < 25; i++) {
            Identifier ch = rb.readIdentifier();
            String ver = rb.readUtf(64);
            if (!("mod_" + i + ":net").equals(ch.toString()) || !("1." + i).equals(ver)) {
                throw new AssertionError("channel mismatch at " + i);
            }
        }
        if (rb.readVarInt() != 0) throw new AssertionError("expected 0 registry markers");
        ok("FML2 S2CModList 150 mods / 25 channels / 5 registries spoof");

        // 4. Empty S2CModList (0 mods)
        byte[] emptyModList = buildWrapped(hs, new byte[]{1, 0, 0, 0});
        byte[] er = ModSpooferClient.buildFmlReply(lw, emptyModList, "empty.test");
        FriendlyByteBuf erb = new FriendlyByteBuf(Unpooled.wrappedBuffer(er));
        erb.readIdentifier(); erb.readVarInt();
        if (erb.readVarInt() != 2 || erb.readVarInt() != 0) throw new AssertionError("empty modlist failed");
        ok("FML2 empty S2CModList");

        // 5. S2CRegistry (3), S2CConfigData (4), S2CModData (5) -> C2SAcknowledge (99)
        for (int id : new int[]{3, 4, 5, 7}) {
            byte[] ar = ModSpooferClient.buildFmlReply(lw, buildWrapped(hs, new byte[]{(byte) id, 0x01}), "ack.test");
            FriendlyByteBuf ab = new FriendlyByteBuf(Unpooled.wrappedBuffer(ar));
            if (!hs.equals(ab.readIdentifier())) throw new AssertionError("ack channel");
            ab.readVarInt();
            if (ab.readVarInt() != 99) throw new AssertionError("expected ACK 99 for id " + id);
        }
        ok("FML2 S2CRegistry/ConfigData/ModData -> C2SAcknowledge(99)");

        // 6. Malformed / truncated / oversized inner payload must NOT throw
        byte[] bad = ModSpooferClient.buildFmlReply(lw, new byte[]{0x05}, "bad.test");
        if (bad == null) throw new AssertionError("null reply on malformed");
        byte[] emptyIn = ModSpooferClient.buildFmlReply(lw, new byte[0], "bad.test");
        if (emptyIn.length != 0) throw new AssertionError("expected empty reply on empty input");
        byte[] fabricAck = ModSpooferClient.buildFmlReply(Identifier.fromNamespaceAndPath("fabric", "registry/sync"), new byte[]{1,2,3}, "fab.test");
        if (fabricAck == null || fabricAck.length != 0) throw new AssertionError("expected empty ACK for fabric");
        ok("malformed / truncated / fabric:registry/sync safety");

        // 7. Reflection target check against REAL ViaFabricPlus-5.0.3 + ViaVersion classes
        Class<?> vfpImpl = Class.forName("com.viaversion.viafabricplus.ViaFabricPlusImpl");
        Class<?> ptImpl = Class.forName("com.viaversion.viafabricplus.protocoltranslator.ProtocolTranslationImpl");
        Class<?> pvClass = Class.forName("com.viaversion.viaversion.api.protocol.version.ProtocolVersion");
        Method mImpl = vfpImpl.getMethod("impl");
        Method mPt = vfpImpl.getMethod("protocolTranslation");
        Method mSet = ptImpl.getMethod("setTargetVersion", pvClass, boolean.class);
        Method mGet = pvClass.getMethod("getProtocol", int.class);
        Method mKnown = pvClass.getMethod("isKnown");
        Method mName = pvClass.getMethod("getName");
        Object pv767 = mGet.invoke(null, 767);
        Object pv763 = mGet.invoke(null, 763);
        if (!Boolean.TRUE.equals(mKnown.invoke(pv767)) || !Boolean.TRUE.equals(mKnown.invoke(pv763))) {
            throw new AssertionError("ViaVersion protocol lookup failed");
        }
        System.out.println("  ViaVersion check: 767=" + mName.invoke(pv767) + ", 763=" + mName.invoke(pv763));
        if (mImpl == null || mPt == null || mSet == null) throw new AssertionError("missing method");
        ok("ViaFabricPlus + ViaVersion reflection targets verified");

        // 8. Private probeSlpProtocol test against local mock SLP server returning protocol 763
        ServerSocket ss = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
        int port = ss.getLocalPort();
        Thread srv = new Thread(() -> {
            try (Socket c = ss.accept()) {
                DataInputStream in = new DataInputStream(c.getInputStream());
                DataOutputStream out = new DataOutputStream(c.getOutputStream());
                int hsLen = readVarInt(in); in.skipBytes(hsLen);
                int rqLen = readVarInt(in); in.skipBytes(rqLen);
                byte[] json = "{\"version\":{\"name\":\"1.20.1\",\"protocol\":763}}".getBytes(StandardCharsets.UTF_8);
                ByteArrayOutputStream pkt = new ByteArrayOutputStream();
                writeVarInt(pkt, 0);
                writeVarInt(pkt, json.length);
                pkt.write(json);
                byte[] pb = pkt.toByteArray();
                writeVarInt(out, pb.length);
                out.write(pb);
                out.flush();
            } catch (Exception ignored) {
            } finally {
                try { ss.close(); } catch (IOException ignored) {}
            }
        });
        srv.start();
        Method probe = ModSpooferClient.class.getDeclaredMethod("probeSlpProtocol", String.class, int.class, int.class);
        probe.setAccessible(true);
        int detected = (int) probe.invoke(null, "127.0.0.1", port, 2000);
        srv.join(2000);
        if (detected != 763) throw new AssertionError("expected 763, got " + detected);
        ok("auto-detect SLP protocol via mock server (detected 763)");

        System.out.println("\nALL " + passed + " TESTS PASSED");
    }

    static void writeVarInt(OutputStream out, int v) throws IOException {
        while ((v & ~0x7F) != 0) { out.write((v & 0x7F) | 0x80); v >>>= 7; }
        out.write(v);
    }

    static int readVarInt(DataInputStream in) throws IOException {
        int n = 0, r = 0; byte b;
        do { b = in.readByte(); r |= (b & 0x7F) << (7 * n++); } while ((b & 0x80) != 0);
        return r;
    }
}