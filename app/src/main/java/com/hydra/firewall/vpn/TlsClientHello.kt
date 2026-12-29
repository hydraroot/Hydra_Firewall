package com.hydra.firewall.vpn

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Minimal, allocation-light parser for a TLS ClientHello record.
 *
 * This only reads the plaintext record/handshake framing that every TLS
 * client (1.0 through 1.3) sends before encryption starts: record header,
 * handshake header, client_version, random, session id, cipher suites,
 * compression methods and extensions. TLS 1.3 does not encrypt any of this,
 * so it works unmodified against modern clients. If the peer uses Encrypted
 * Client Hello (ECH), the "real" SNI is inside an encrypted payload and only
 * the (often decoy) outer SNI is visible here - that limitation is inherent
 * to operating without root/MITM and is documented rather than worked around.
 */
object TlsClientHello {

    data class Info(
        val sni: String?,
        val bytesConsumed: Int
    )

    private const val CONTENT_TYPE_HANDSHAKE = 0x16
    private const val HANDSHAKE_TYPE_CLIENT_HELLO = 0x01

    /**
     * Attempts to parse a single TLS record containing (all of) a ClientHello
     * from [buf]. Returns null if [buf] does not yet contain a complete
     * ClientHello (caller should buffer more bytes and retry) or if it is
     * clearly not a TLS handshake at all (caller should give up immediately).
     *
     * Throws nothing: any malformed input results in null so callers never
     * need a try/catch around normal traffic that simply isn't TLS.
     */
    fun tryParse(buf: ByteArray): Info? = runCatching { parseInternal(joinHandshakeRecords(buf)) }.getOrNull()

    /** Cheap upfront check so callers can bail out fast on obviously non-TLS traffic. */
    fun looksLikeTlsRecord(buf: ByteArray): Boolean {
        if (buf.size < 3) return true // not enough data yet to decide either way
        val contentType = buf[0].toInt() and 0xFF
        val major = buf[1].toInt() and 0xFF
        val minor = buf[2].toInt() and 0xFF
        return contentType == CONTENT_TYPE_HANDSHAKE && major == 0x03 && minor in 0x00..0x04
    }

    /**
     * A ClientHello may be split over several handshake records, which servers accept. Joins them
     * into one so splitting cannot hide the SNI. Returns [buf] unchanged when nothing needs joining.
     */
    private fun joinHandshakeRecords(buf: ByteArray): ByteArray {
        fun u8(i: Int) = buf[i].toInt() and 0xFF
        fun isHandshake(at: Int) = at + 5 <= buf.size && u8(at) == CONTENT_TYPE_HANDSHAKE && u8(at + 1) == 0x03
        fun recordLength(at: Int) = (u8(at + 3) shl 8) or u8(at + 4)
        if (!isHandshake(0) || 5 + recordLength(0) > buf.size) return buf

        val body = java.io.ByteArrayOutputStream()
        var offset = 0
        var records = 0
        while (isHandshake(offset) && offset + 5 + recordLength(offset) <= buf.size) {
            body.write(buf, offset + 5, recordLength(offset))
            offset += 5 + recordLength(offset)
            records++
            val joined = body.toByteArray()
            if (joined.size >= 4) {
                val needed = 4 + (((joined[1].toInt() and 0xFF) shl 16) or
                    ((joined[2].toInt() and 0xFF) shl 8) or (joined[3].toInt() and 0xFF))
                if (joined.size >= needed) {
                    if (records == 1 || joined.size > 0xFFFF) return buf
                    return byteArrayOf(
                        CONTENT_TYPE_HANDSHAKE.toByte(), 0x03, 0x01,
                        (joined.size ushr 8).toByte(), joined.size.toByte()
                    ) + joined
                }
            }
        }
        return buf
    }

    private fun parseInternal(buf: ByteArray): Info? {
        if (buf.size < 5) return null
        val bb = ByteBuffer.wrap(buf).order(ByteOrder.BIG_ENDIAN)
        val contentType = bb.get().toInt() and 0xFF
        if (contentType != CONTENT_TYPE_HANDSHAKE) return null
        bb.position(bb.position() + 2) // record version
        val recordLen = bb.short.toInt() and 0xFFFF
        if (buf.size < 5 + recordLen) return null // incomplete record, caller should buffer more

        if (bb.remaining() < 4) return null
        val handshakeType = bb.get().toInt() and 0xFF
        if (handshakeType != HANDSHAKE_TYPE_CLIENT_HELLO) return null
        val hsLen = ((bb.get().toInt() and 0xFF) shl 16) or ((bb.get().toInt() and 0xFF) shl 8) or (bb.get().toInt() and 0xFF)
        if (bb.remaining() < hsLen) return null

        bb.position(bb.position() + 2) // client_version
        // random: 32 bytes
        if (bb.remaining() < 32) return null
        bb.position(bb.position() + 32)

        // session id
        if (bb.remaining() < 1) return null
        val sessionIdLen = bb.get().toInt() and 0xFF
        if (bb.remaining() < sessionIdLen) return null
        bb.position(bb.position() + sessionIdLen)

        // cipher suites
        if (bb.remaining() < 2) return null
        val cipherSuitesLen = bb.short.toInt() and 0xFFFF
        if (bb.remaining() < cipherSuitesLen || cipherSuitesLen % 2 != 0) return null
        bb.position(bb.position() + cipherSuitesLen)

        // compression methods
        if (bb.remaining() < 1) return null
        val compLen = bb.get().toInt() and 0xFF
        if (bb.remaining() < compLen) return null
        bb.position(bb.position() + compLen)

        var sni: String? = null

        if (bb.remaining() >= 2) {
            val extTotalLen = bb.short.toInt() and 0xFFFF
            val extEnd = (bb.position() + extTotalLen).coerceAtMost(bb.limit())
            while (bb.position() + 4 <= extEnd) {
                val extType = bb.short.toInt() and 0xFFFF
                val extLen = bb.short.toInt() and 0xFFFF
                val extStart = bb.position()
                if (extStart + extLen > extEnd) break
                if (extType == 0x0000) sni = parseSni(bb, extStart, extLen) // server_name
                bb.position(extStart + extLen)
            }
        }

        return Info(sni = sni, bytesConsumed = 5 + recordLen)
    }

    private fun parseSni(bb: ByteBuffer, extStart: Int, extLen: Int): String? {
        if (extLen < 5) return null
        val listLen = ((bb.get(extStart).toInt() and 0xFF) shl 8) or (bb.get(extStart + 1).toInt() and 0xFF)
        if (listLen < 3 || extStart + 2 + listLen > extStart + extLen) return null
        val nameType = bb.get(extStart + 2).toInt() and 0xFF
        if (nameType != 0x00) return null // host_name only
        val nameLen = ((bb.get(extStart + 3).toInt() and 0xFF) shl 8) or (bb.get(extStart + 4).toInt() and 0xFF)
        if (extStart + 5 + nameLen > extStart + extLen) return null
        val bytes = ByteArray(nameLen)
        for (i in 0 until nameLen) bytes[i] = bb.get(extStart + 5 + i)
        return String(bytes, Charsets.US_ASCII).lowercase().trim().takeIf { it.isNotEmpty() && it.all { c -> c.code in 0x20..0x7E } }
    }
}
