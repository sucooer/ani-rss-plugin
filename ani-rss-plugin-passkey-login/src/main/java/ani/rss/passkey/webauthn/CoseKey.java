package ani.rss.passkey.webauthn;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.EdECPoint;
import java.security.spec.EdECPublicKeySpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Map;

/**
 * COSE 公钥解析与签名校验，支持 ES256/384/512、RS256/384/512、PS256/384/512、EdDSA(Ed25519)
 */
public final class CoseKey {

    public static final int ALG_ES256 = -7;
    public static final int ALG_EDDSA = -8;
    public static final int ALG_ES384 = -35;
    public static final int ALG_ES512 = -36;
    public static final int ALG_PS256 = -37;
    public static final int ALG_PS384 = -38;
    public static final int ALG_PS512 = -39;
    public static final int ALG_RS256 = -257;
    public static final int ALG_RS384 = -258;
    public static final int ALG_RS512 = -259;

    private final PublicKey publicKey;
    private final int algorithm;
    private final String description;

    private CoseKey(PublicKey publicKey, int algorithm, String description) {
        this.publicKey = publicKey;
        this.algorithm = algorithm;
        this.description = description;
    }

    public PublicKey getPublicKey() {
        return publicKey;
    }

    public int getAlgorithm() {
        return algorithm;
    }

    public String getDescription() {
        return description;
    }

    /**
     * 解析 COSE_Key 字节
     */
    public static CoseKey parse(byte[] coseBytes) {
        if (coseBytes == null || coseBytes.length == 0) {
            throw new IllegalArgumentException("COSE 公钥为空");
        }
        Object decoded = Cbor.decode(coseBytes);
        if (!(decoded instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException("无效的 COSE 公钥");
        }
        Long kty = number(map.get(1L));
        if (kty == null) {
            throw new IllegalArgumentException("COSE 公钥缺少 kty");
        }
        long keyType = kty;
        if (keyType == 2L) {
            return parseEc2(map);
        }
        if (keyType == 3L) {
            return parseRsa(map);
        }
        if (keyType == 1L) {
            return parseOkp(map);
        }
        throw new IllegalArgumentException("不支持的 COSE 密钥类型: " + keyType);
    }

    private static CoseKey parseEc2(Map<?, ?> map) {
        Long crvObj = number(map.get(-1L));
        if (crvObj == null) {
            throw new IllegalArgumentException("EC2 公钥缺少 crv");
        }
        long crv = crvObj;
        String curveName;
        String sigAlg;
        int defaultAlg;
        if (crv == 1L) {
            curveName = "secp256r1";
            sigAlg = "SHA256withECDSA";
            defaultAlg = ALG_ES256;
        } else if (crv == 2L) {
            curveName = "secp384r1";
            sigAlg = "SHA384withECDSA";
            defaultAlg = ALG_ES384;
        } else if (crv == 3L) {
            curveName = "secp521r1";
            sigAlg = "SHA512withECDSA";
            defaultAlg = ALG_ES512;
        } else {
            throw new IllegalArgumentException("不支持的 EC 曲线: " + crv);
        }
        byte[] x = bytes(map.get(-2L));
        byte[] y = bytes(map.get(-3L));
        if (x == null || y == null) {
            throw new IllegalArgumentException("EC2 公钥缺少坐标");
        }
        int alg = resolveAlgorithm(map, defaultAlg);
        if (alg != -7 && alg != -35 && alg != -36) {
            throw new IllegalArgumentException("EC2 公钥算法不匹配: " + alg);
        }
        try {
            AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
            parameters.init(new ECGenParameterSpec(curveName));
            ECParameterSpec spec = parameters.getParameterSpec(ECParameterSpec.class);
            ECPoint point = new ECPoint(new BigInteger(1, x), new BigInteger(1, y));
            PublicKey publicKey = KeyFactory.getInstance("EC")
                    .generatePublic(new ECPublicKeySpec(point, spec));
            return new CoseKey(publicKey, alg, "EC " + curveName);
        } catch (Exception e) {
            throw new IllegalArgumentException("解析 EC 公钥失败: " + e.getMessage(), e);
        }
    }

    private static CoseKey parseRsa(Map<?, ?> map) {
        byte[] n = bytes(map.get(-1L));
        byte[] e = bytes(map.get(-2L));
        if (n == null || e == null) {
            throw new IllegalArgumentException("RSA 公钥缺少 n/e");
        }
        int alg = resolveAlgorithm(map, ALG_RS256);
        if (alg != ALG_RS256 && alg != ALG_RS384 && alg != ALG_RS512
                && alg != ALG_PS256 && alg != ALG_PS384 && alg != ALG_PS512) {
            throw new IllegalArgumentException("RSA 公钥算法不支持: " + alg);
        }
        try {
            PublicKey publicKey = KeyFactory.getInstance("RSA").generatePublic(
                    new RSAPublicKeySpec(new BigInteger(1, n), new BigInteger(1, e)));
            return new CoseKey(publicKey, alg, "RSA " + n.length * 8 + "bit");
        } catch (Exception e1) {
            throw new IllegalArgumentException("解析 RSA 公钥失败: " + e1.getMessage(), e1);
        }
    }

    private static CoseKey parseOkp(Map<?, ?> map) {
        Long crvObj = number(map.get(-1L));
        if (crvObj == null || crvObj != 6L) {
            throw new IllegalArgumentException("仅支持 Ed25519 类型的 OKP 公钥");
        }
        byte[] x = bytes(map.get(-2L));
        if (x == null || x.length != 32) {
            throw new IllegalArgumentException("Ed25519 公钥长度无效");
        }
        int alg = resolveAlgorithm(map, ALG_EDDSA);
        if (alg != ALG_EDDSA) {
            throw new IllegalArgumentException("OKP 公钥算法不支持: " + alg);
        }
        try {
            byte[] copy = x.clone();
            boolean xOdd = (copy[copy.length - 1] & 0x80) != 0;
            copy[copy.length - 1] &= 0x7f;
            byte[] reversed = new byte[copy.length];
            for (int i = 0; i < copy.length; i++) {
                reversed[i] = copy[copy.length - 1 - i];
            }
            BigInteger y = new BigInteger(1, reversed);
            PublicKey publicKey = KeyFactory.getInstance("Ed25519").generatePublic(
                    new EdECPublicKeySpec(NamedParameterSpec.ED25519, new EdECPoint(xOdd, y)));
            return new CoseKey(publicKey, alg, "Ed25519");
        } catch (Exception e) {
            throw new IllegalArgumentException("解析 Ed25519 公钥失败: " + e.getMessage(), e);
        }
    }

    private static int resolveAlgorithm(Map<?, ?> map, int defaultAlg) {
        Long alg = number(map.get(3L));
        return alg == null ? defaultAlg : alg.intValue();
    }

    private static Long number(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        return null;
    }

    private static byte[] bytes(Object value) {
        if (value instanceof byte[] bytes) {
            return bytes;
        }
        return null;
    }

    /**
     * 使用公钥校验证书签名（data 为已拼接好的待签名数据）
     */
    public boolean verify(byte[] data, byte[] signature) {
        if (data == null || signature == null || signature.length == 0) {
            return false;
        }
        String sigAlg = signatureAlgorithm(algorithm);
        if (sigAlg == null) {
            return false;
        }
        try {
            Signature verifier = Signature.getInstance(sigAlg);
            if (algorithm == ALG_PS256 || algorithm == ALG_PS384 || algorithm == ALG_PS512) {
                verifier.setParameter(pssParameter(algorithm));
            }
            verifier.initVerify(publicKey);
            verifier.update(data);
            return verifier.verify(signature);
        } catch (Exception e) {
            return false;
        }
    }

    public static String signatureAlgorithm(int alg) {
        return switch (alg) {
            case ALG_ES256 -> "SHA256withECDSA";
            case ALG_ES384 -> "SHA384withECDSA";
            case ALG_ES512 -> "SHA512withECDSA";
            case ALG_RS256 -> "SHA256withRSA";
            case ALG_RS384 -> "SHA384withRSA";
            case ALG_RS512 -> "SHA512withRSA";
            case ALG_PS256, ALG_PS384, ALG_PS512 -> "RSASSA-PSS";
            case ALG_EDDSA -> "Ed25519";
            default -> null;
        };
    }

    private static PSSParameterSpec pssParameter(int alg) {
        if (alg == ALG_PS384) {
            return new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1);
        }
        if (alg == ALG_PS512) {
            return new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1);
        }
        return new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);
    }
}
