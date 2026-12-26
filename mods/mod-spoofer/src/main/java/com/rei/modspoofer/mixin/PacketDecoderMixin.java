package com.rei.modspoofer.mixin;

import com.rei.modspoofer.ModSpooferClient;
import com.rei.modspoofer.RawQueryAnswerPayload;
import io.netty.buffer.ByteBuf;
import io.netty.channel.ChannelHandlerContext;
import net.minecraft.network.Connection;
import net.minecraft.network.ConnectionProtocol;
import net.minecraft.network.PacketDecoder;
import net.minecraft.network.ProtocolInfo;
import net.minecraft.network.ProtocolSwapHandler;
import net.minecraft.network.SkipPacketException;
import net.minecraft.network.codec.StreamCodec;
import net.minecraft.network.protocol.Packet;
import net.minecraft.network.protocol.common.ClientboundCustomPayloadPacket;
import net.minecraft.network.protocol.common.custom.BrandPayload;
import net.minecraft.network.protocol.common.custom.CustomPacketPayload;
import net.minecraft.network.protocol.login.ServerboundCustomQueryAnswerPacket;
import net.minecraft.resources.Identifier;
import org.spongepowered.asm.mixin.Final;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.Shadow;
import org.spongepowered.asm.mixin.Unique;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Prevents Netty ByteToMessageDecoder cumulation corruption when playing on modded
 * (NeoForge/Forge) servers over ViaFabricPlus.
 *
 * Root cause:
 * When vanilla PacketDecoder reads a packet that leaves extra trailing bytes
 * (in.readableBytes() > 0), or throws a non-SkipPacketException during decode,
 * it throws IOException WITHOUT draining `in`. When neoforge-bridge's
 * ConnectionMixin suppresses the resulting DecoderException in exceptionCaught,
 * Netty's ByteToMessageDecoder retains those unread bytes in its cumulation buffer
 * and prepends them to the next packet frame — shifting every subsequent packet ID
 * (e.g., 1 -> 5 -> 12 -> 72 -> 54600 -> 115420 extra bytes) until KeepAlive breaks
 * and the client hits ReadTimeoutException ("Timed out").
 *
 * Always draining remaining bytes inside decode() keeps every frame 100% aligned.
 */
@Mixin(PacketDecoder.class)
public abstract class PacketDecoderMixin {
    @Shadow
    @Final
    private ProtocolInfo<?> protocolInfo;

    @Unique
    private static final int MAX_LOGS_PER_KEY = 5;
    @Unique
    private static final Map<String, AtomicInteger> LOG_COUNTS = new ConcurrentHashMap<>();

    @SuppressWarnings({"unchecked", "rawtypes"})
    @Inject(method = "decode", at = @At("HEAD"), cancellable = true)
    private void modSpoofer$safeDecodeAndDrain(
            ChannelHandlerContext ctx,
            ByteBuf in,
            List<Object> out,
            CallbackInfo ci
    ) {
        ConnectionProtocol proto = this.protocolInfo.id();
        if (proto != ConnectionProtocol.PLAY && proto != ConnectionProtocol.CONFIGURATION && proto != ConnectionProtocol.LOGIN) {
            return;
        }
        ci.cancel();

        int initialBytes = in.readableBytes();
        if (initialBytes <= 0) {
            return;
        }
        if (proto == ConnectionProtocol.LOGIN || proto == ConnectionProtocol.CONFIGURATION) {
            ModSpooferClient.bindActiveChannel(ctx.channel());
        }
        if (ModSpooferClient.isActiveChannel(ctx.channel())) {
            ModSpooferClient.touchActivity();
        }

        int startIdx = in.readerIndex();
        int peekedId = modSpoofer$peekVarInt(in, startIdx);

        Packet<?> packet;
        try {
            StreamCodec codec = this.protocolInfo.codec();
            packet = (Packet<?>) codec.decode(in);
        } catch (Throwable t) {
            int rem = in.readableBytes();
            if (t instanceof SkipPacketException) {
                if (rem > 0) {
                    in.skipBytes(rem);
                }
                return;
            }
            if (proto == ConnectionProtocol.LOGIN) {
                // Vanilla/Fabric reject custom_query payloads over 1,048,576 bytes (a 459-mod Forge pack's
                // S2CRegistry snapshot for minecraft:item is ~1.85 MB). Parse the envelope from the raw frame
                // and answer like the normal path would, before draining the frame.
                int frameLen = in.writerIndex() - startIdx;
                byte[] frame = new byte[frameLen];
                in.getBytes(startIdx, frame);
                ModSpooferClient.OversizedLoginReply ov = ModSpooferClient.parseOversizedLoginQuery(frame);
                if (ov != null) {
                    Connection connection = ctx.pipeline().get(Connection.class);
                    if (connection != null) {
                        connection.send(new ServerboundCustomQueryAnswerPacket(
                                ov.transactionId(), new RawQueryAnswerPayload(ov.payload())));
                        ModSpooferClient.LOGGER.info("[ModSpoofer] Oversized LOGIN frame ({}B) tx={} handled without decoding; stream stays in sync",
                                frameLen, ov.transactionId());
                    } else {
                        ModSpooferClient.LOGGER.warn("[ModSpoofer] Oversized LOGIN frame tx={} but no Connection handler in pipeline", ov.transactionId());
                    }
                }
            }
            String hex = modSpoofer$hexPreview(in, Math.max(startIdx, in.readerIndex()), 24);
            if (rem > 0) {
                in.skipBytes(rem);
            }
            String key = proto.id() + ":err:" + peekedId + ":" + t.getClass().getSimpleName();
            int n = LOG_COUNTS.computeIfAbsent(key, k -> new AtomicInteger()).incrementAndGet();
            if (n <= MAX_LOGS_PER_KEY) {
                Throwable root = t;
                while (root.getCause() != null && root.getCause() != root) root = root.getCause();
                ModSpooferClient.LOGGER.warn(
                        "[ModSpoofer] Drained failed packet [{}:id=0x{}] (initial={}B, rem={}B, hex={}): {}: {} | root={}: {}",
                        proto.id(),
                        Integer.toHexString(peekedId),
                        initialBytes,
                        rem,
                        hex,
                        t.getClass().getSimpleName(),
                        t.getMessage(),
                        root.getClass().getName(),
                        root.getMessage()
                );
            }
            return;
        }

        int extra = in.readableBytes();
        if (extra > 0) {
            int extraStart = in.readerIndex();
            String hex = modSpoofer$hexPreview(in, extraStart, 32);
            in.skipBytes(extra);

            String pktIdStr = String.valueOf(packet.type());
            String key = proto.id() + ":extra:" + pktIdStr;
            int n = LOG_COUNTS.computeIfAbsent(key, k -> new AtomicInteger()).incrementAndGet();
            if (n <= MAX_LOGS_PER_KEY) {
                ModSpooferClient.LOGGER.warn(
                        "[ModSpoofer] Drained {} extra byte(s) after [{}:{}] ({}, wireId=0x{}, initial={}B, extraHex={})",
                        extra,
                        proto.id(),
                        pktIdStr,
                        packet.getClass().getSimpleName(),
                        Integer.toHexString(peekedId),
                        initialBytes,
                        hex
                );
            }

            // Avoid injecting a malformed bundle delimiter into the client bundle tracker
            if (pktIdStr.endsWith("bundle_delimiter")) {
                return;
            }
        }

        if (proto == ConnectionProtocol.CONFIGURATION) {
            String pName = String.valueOf(packet.type());
            if (pName.contains("custom_payload") || pName.contains("finish_configuration") || pName.contains("disconnect") || pName.contains("keep_alive")) {
                String key = "cfg:" + pName;
                int n = pName.contains("keep_alive") ? LOG_COUNTS.computeIfAbsent(key, k -> new AtomicInteger()).incrementAndGet() : 1;
                if (n <= 3) {
                    String rawHex = modSpoofer$hexPreview(in, startIdx, 700);
                    String ascii = modSpoofer$asciiPreview(in, startIdx, 700);
                    ModSpooferClient.LOGGER.info(
                            "[ModSpoofer] CFG IN [{}] wireId=0x{} len={}B ascii='{}' hex={}",
                            pName,
                            Integer.toHexString(peekedId),
                            initialBytes,
                            ascii,
                            rawHex
                    );
                }
            }
        }

        if (packet instanceof ClientboundCustomPayloadPacket ccp && ModSpooferClient.isActiveChannel(ctx.channel())) {
            CustomPacketPayload pl = ccp.payload();
            if (pl != null && pl.type() != null) {
                if (pl instanceof BrandPayload bp) {
                    ModSpooferClient.recordBrand(bp.brand());
                }
                Identifier pid = pl.type().id();
                if (pid != null) {
                    String ns = pid.getNamespace();
                    String path = pid.getPath();
                    if ("neoforge".equals(ns) && ("register".equals(path) || "network".equals(path))) {
                        ModSpooferClient.recordLoader("neoforge");
                    } else if ("fml".equals(ns)) {
                        ModSpooferClient.recordLoader("forge");
                    } else if ("c".equals(ns)) {
                        if ("register".equals(path)) {
                            ModSpooferClient.captureFabricRegister(pl);
                        } else if ("version".equals(path)) {
                            ModSpooferClient.captureFabricVersion(pl);
                        }
                    }
                }
            }
        }

        out.add(packet);
        ProtocolSwapHandler.handleInboundTerminalPacket(ctx, packet);
    }

    @Unique
    private static String modSpoofer$asciiPreview(ByteBuf buf, int startIdx, int maxBytes) {
        int end = Math.min(buf.writerIndex(), startIdx + maxBytes);
        if (startIdx >= end) return "";
        StringBuilder sb = new StringBuilder(end - startIdx);
        for (int i = startIdx; i < end; i++) {
            int b = buf.getByte(i) & 0xFF;
            sb.append((b >= 32 && b < 127) ? (char) b : '.');
        }
        return sb.toString();
    }

    @Unique
    private static int modSpoofer$peekVarInt(ByteBuf buf, int startIdx) {
        int numRead = 0;
        int result = 0;
        int writerIdx = buf.writerIndex();
        while (numRead < 5 && startIdx + numRead < writerIdx) {
            byte b = buf.getByte(startIdx + numRead);
            result |= (b & 0x7F) << (7 * numRead);
            numRead++;
            if ((b & 0x80) == 0) {
                return result;
            }
        }
        return -1;
    }

    @Unique
    private static String modSpoofer$hexPreview(ByteBuf buf, int startIdx, int maxBytes) {
        int end = Math.min(buf.writerIndex(), startIdx + maxBytes);
        if (startIdx >= end) {
            return "";
        }
        StringBuilder sb = new StringBuilder((end - startIdx) * 3);
        for (int i = startIdx; i < end; i++) {
            if (i > startIdx) sb.append(' ');
            int v = buf.getByte(i) & 0xFF;
            if (v < 0x10) sb.append('0');
            sb.append(Integer.toHexString(v));
        }
        if (buf.writerIndex() - startIdx > maxBytes) {
            sb.append(" ...");
        }
        return sb.toString();
    }
}
