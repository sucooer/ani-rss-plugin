package ani.rss.passkey;

import lombok.Data;
import lombok.experimental.Accessors;

import java.util.ArrayList;
import java.util.List;

/**
 * 已注册的通行密钥（WebAuthn 凭据）信息
 */
@Data
@Accessors(chain = true)
public class PasskeyCredential {

    /**
     * 凭据 ID（base64url）
     */
    private String id;

    /**
     * COSE 公钥（base64url）
     */
    private String publicKey;

    /**
     * COSE 算法编号（-7 ES256、-257 RS256、-8 EdDSA 等）
     */
    private Integer algorithm;

    /**
     * 用户句柄 userHandle（base64url）
     */
    private String userId;

    /**
     * 注册时的账号用户名
     */
    private String username;

    /**
     * 用户自定义的显示名称（如：我的笔记本）
     */
    private String label;

    /**
     * 认证器 AAGUID（十六进制）
     */
    private String aaguid;

    /**
     * 证明格式
     */
    private String attestationFormat;

    /**
     * 传输方式（usb / nfc / ble / internal）
     */
    private List<String> transports = new ArrayList<>();

    /**
     * 是否可备份（BE 标志）
     */
    private Boolean backupEligible;

    /**
     * 当前是否已备份（BS 标志）
     */
    private Boolean backupState;

    /**
     * 是否完成过用户验证（UV 标志）
     */
    private Boolean uvInitialized;

    /**
     * 注册时间
     */
    private Long createdAt;

    /**
     * 最近一次登录时间
     */
    private Long lastUsedAt;

    /**
     * 签名计数器
     */
    private Long signCount;
}
