package ani.rss.passkey;

import lombok.Data;
import lombok.experimental.Accessors;

/**
 * 通行密钥插件设置
 */
@Data
@Accessors(chain = true)
public class PasskeySettings {

    /**
     * 是否允许使用通行密钥登录
     */
    private Boolean enabled = true;

    /**
     * 依赖方 ID（RP ID），留空时按请求 Host 自动推导
     */
    private String rpId = "";

    /**
     * 期望的来源 Origin，留空时按请求协议与 Host 自动推导
     */
    private String origin = "";

    /**
     * 依赖方显示名称
     */
    private String rpName = "ANI-RSS";
}
