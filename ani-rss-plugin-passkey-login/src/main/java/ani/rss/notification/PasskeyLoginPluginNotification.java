package ani.rss.notification;

import ani.rss.entity.Ani;
import ani.rss.entity.NotificationConfig;
import ani.rss.enums.NotificationStatusEnum;
import ani.rss.passkey.PasskeyBootstrap;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

/**
 * 通行密钥登录插件入口。
 * <p>
 * ani-rss 外部插件仅扫描 download 与 notification 包，本类实现 {@link BaseNotification}
 * 以便被主程序加载与实例化，真正的功能由 {@link PasskeyBootstrap} 在构造时注册的
 * HTTP 接口与页面提供（入口：/api/passkey/）。
 */
@Slf4j
@Component
public class PasskeyLoginPluginNotification implements BaseNotification {

    public PasskeyLoginPluginNotification() {
        try {
            PasskeyBootstrap.install();
        } catch (Throwable e) {
            log.error("通行密钥登录插件初始化失败: {}", e.getMessage(), e);
        }
    }

    @Override
    public void test(NotificationConfig notificationConfig, Ani ani, String text, NotificationStatusEnum notificationStatusEnum) {
        log.info("通行密钥登录插件无需作为通知配置，请访问 {}/ 管理通行密钥", PasskeyBootstrap.BASE);
    }

    @Override
    public Boolean send(NotificationConfig notificationConfig, Ani ani, String text, NotificationStatusEnum notificationStatusEnum) {
        // 不承担通知职责
        return true;
    }
}
