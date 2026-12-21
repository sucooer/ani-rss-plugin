package ani.rss.passkey.webauthn;

import java.util.Arrays;

/**
 * WebAuthn authenticatorData 解析
 */
public final class AuthData {

    public static final int FLAG_UP = 0x01;
    public static final int FLAG_UV = 0x04;
    public static final int FLAG_BE = 0x08;
    public static final int FLAG_BS = 0x10;
    public static final int FLAG_AT = 0x40;
    public static final int FLAG_ED = 0x80;

    private final byte[] raw;
    private final byte[] rpIdHash;
    private final int flags;
    private final long signCount;
    private final String aaguid;
    private final byte[] credentialId;
    private final byte[] coseKey;

    private AuthData(byte[] raw, byte[] rpIdHash, int flags, long signCount,
                     String aaguid, byte[] credentialId, byte[] coseKey) {
        this.raw = raw;
        this.rpIdHash = rpIdHash;
        this.flags = flags;
        this.signCount = signCount;
        this.aaguid = aaguid;
        this.credentialId = credentialId;
        this.coseKey = coseKey;
    }

    public static AuthData parse(byte[] raw) {
        if (raw == null || raw.length < 37) {
            throw new IllegalArgumentException("authenticatorData 长度无效");
        }
        byte[] rpIdHash = Arrays.copyOfRange(raw, 0, 32);
        int flags = raw[32] & 0xff;
        long signCount = ((raw[33] & 0xffL) << 24) | ((raw[34] & 0xffL) << 16)
                | ((raw[35] & 0xffL) << 8) | (raw[36] & 0xffL);
        String aaguid = null;
        byte[] credentialId = null;
        byte[] coseKey = null;
        int pos = 37;
        if ((flags & FLAG_AT) != 0) {
            if (pos + 18 > raw.length) {
                throw new IllegalArgumentException("authenticatorData 缺少证明数据");
            }
            byte[] aaguidBytes = Arrays.copyOfRange(raw, pos, pos + 16);
            aaguid = toHex(aaguidBytes);
            pos += 16;
            int credIdLength = ((raw[pos] & 0xff) << 8) | (raw[pos + 1] & 0xff);
            pos += 2;
            if (credIdLength <= 0 || credIdLength > 1024 || pos + credIdLength > raw.length) {
                throw new IllegalArgumentException("凭据 ID 长度无效");
            }
            credentialId = Arrays.copyOfRange(raw, pos, pos + credIdLength);
            pos += credIdLength;
            if (pos < raw.length) {
                Cbor.Reader reader = new Cbor.Reader(raw, pos, raw.length - pos);
                reader.read();
                int end = reader.position();
                coseKey = Arrays.copyOfRange(raw, pos, end);
            }
        }
        return new AuthData(raw, rpIdHash, flags, signCount, aaguid, credentialId, coseKey);
    }

    public byte[] getRaw() {
        return raw;
    }

    public byte[] getRpIdHash() {
        return rpIdHash;
    }

    public int getFlags() {
        return flags;
    }

    public long getSignCount() {
        return signCount;
    }

    public String getAaguid() {
        return aaguid;
    }

    public byte[] getCredentialId() {
        return credentialId;
    }

    public byte[] getCoseKey() {
        return coseKey;
    }

    public boolean userPresent() {
        return (flags & FLAG_UP) != 0;
    }

    public boolean userVerified() {
        return (flags & FLAG_UV) != 0;
    }

    public boolean backupEligible() {
        return (flags & FLAG_BE) != 0;
    }

    public boolean backupState() {
        return (flags & FLAG_BS) != 0;
    }

    public boolean attestedCredentialData() {
        return (flags & FLAG_AT) != 0;
    }

    public boolean hasExtensions() {
        return (flags & FLAG_ED) != 0;
    }

    public static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >> 4) & 0xf, 16));
            sb.append(Character.forDigit(b & 0xf, 16));
        }
        return sb.toString();
    }
}
