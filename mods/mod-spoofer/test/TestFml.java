import com.rei.modspoofer.ModSpooferClient;
import io.netty.buffer.Unpooled;
import net.minecraft.network.FriendlyByteBuf;
import net.minecraft.resources.Identifier;

public class TestFml {
    public static void main(String[] args) {
        Identifier lw = Identifier.fromNamespaceAndPath("fml", "loginwrapper");
        Identifier hs = Identifier.fromNamespaceAndPath("fml", "handshake");

        // Build S2CModList (id 1): 2 mods, 2 channels, 1 registry
        FriendlyByteBuf inner = new FriendlyByteBuf(Unpooled.buffer());
        inner.writeVarInt(1);
        inner.writeVarInt(2);
        inner.writeUtf("create");
        inner.writeUtf("jei");
        inner.writeVarInt(2);
        inner.writeIdentifier(Identifier.fromNamespaceAndPath("create", "network"));
        inner.writeUtf("1.2");
        inner.writeIdentifier(Identifier.fromNamespaceAndPath("jei", "channel"));
        inner.writeUtf("ABSENT");
        inner.writeVarInt(1);
        inner.writeIdentifier(Identifier.fromNamespaceAndPath("minecraft", "block"));
        byte[] innerBytes = new byte[inner.readableBytes()];
        inner.readBytes(innerBytes);

        FriendlyByteBuf outer = new FriendlyByteBuf(Unpooled.buffer());
        outer.writeIdentifier(hs);
        outer.writeVarInt(innerBytes.length);
        outer.writeBytes(innerBytes);
        byte[] raw = new byte[outer.readableBytes()];
        outer.readBytes(raw);

        // Call buildFmlReply directly
        // Note: FabricLoader.getInstance() is not booted in standalone test, so verify saveSpoofLog is caught gracefully
        byte[] reply = ModSpooferClient.buildFmlReply(lw, raw, "test.local");
        FriendlyByteBuf rb = new FriendlyByteBuf(Unpooled.wrappedBuffer(reply));
        Identifier rCh = rb.readIdentifier();
        int rLen = rb.readVarInt();
        if (!hs.equals(rCh)) throw new AssertionError("bad channel: " + rCh);
        if (rLen != rb.readableBytes()) throw new AssertionError("len mismatch");
        int msgId = rb.readVarInt();
        if (msgId != 2) throw new AssertionError("expected C2SModListReply (2), got " + msgId);
        int modCount = rb.readVarInt();
        if (modCount != 2) throw new AssertionError("expected 2 mods, got " + modCount);
        String m1 = rb.readUtf(64), m2 = rb.readUtf(64);
        if (!"create".equals(m1) || !"jei".equals(m2)) throw new AssertionError("bad mods: " + m1 + "," + m2);
        int chCount = rb.readVarInt();
        if (chCount != 2) throw new AssertionError("expected 2 channels");
        System.out.println("FML_REPLY_OK mods=" + m1 + "," + m2 + " channels=" + chCount + " bytes=" + reply.length);

        // Test S2CRegistry (id 3) -> C2SAcknowledge (99)
        FriendlyByteBuf ackIn = new FriendlyByteBuf(Unpooled.buffer());
        ackIn.writeIdentifier(hs);
        ackIn.writeVarInt(1);
        ackIn.writeVarInt(3);
        byte[] ackRaw = new byte[ackIn.readableBytes()];
        ackIn.readBytes(ackRaw);
        byte[] ackReply = ModSpooferClient.buildFmlReply(lw, ackRaw, "test.local");
        FriendlyByteBuf ab = new FriendlyByteBuf(Unpooled.wrappedBuffer(ackReply));
        ab.readIdentifier(); ab.readVarInt();
        int ackId = ab.readVarInt();
        if (ackId != 99) throw new AssertionError("expected ACK 99, got " + ackId);
        System.out.println("FML_ACK_OK id=" + ackId);
    }
}
