package ani.rss.passkey;

import cn.hutool.extra.spring.SpringUtil;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import org.springframework.web.servlet.handler.AbstractHandlerMapping;
import org.springframework.web.servlet.handler.MappedInterceptor;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.List;

/**
 * 插件启动引导：把通行密钥的接口与页面动态注册到主程序已有的 Spring MVC 映射中，
 * 并向 /api/custom.js 追加引导脚本。
 * <p>
 * 主程序外部插件仅支持 download / notification / webui 三种类型，插件 Bean 在
 * ApplicationRunner 阶段才被加载，此时自带 @RestController 不会被自动扫描，
 * 因此这里直接调用 {@link RequestMappingHandlerMapping#registerMapping} 完成注册。
 */
@Slf4j
public final class PasskeyBootstrap {

    public static final String BASE = "/api/passkey";

    private PasskeyBootstrap() {
    }

    public static void install() {
        RequestMappingHandlerMapping mapping = SpringUtil.getBean("requestMappingHandlerMapping", RequestMappingHandlerMapping.class);
        PasskeyEndpoints endpoints = new PasskeyEndpoints();

        register(mapping, endpoints, new String[]{BASE + "/bootstrap.js"}, RequestMethod.GET, "bootstrapJs");
        // 拦截首页注入 bootstrap，第三方 WebUI 不加载 custom.js 时也能获得通行密钥入口
        register(mapping, endpoints, new String[]{"/", "/index.html"}, RequestMethod.GET, "indexPage");
        register(mapping, endpoints, new String[]{BASE, BASE + "/"}, RequestMethod.GET, "managePage");

        register(mapping, endpoints, new String[]{BASE + "/api/status"}, RequestMethod.GET, "status");

        register(mapping, endpoints, new String[]{BASE + "/api/register/options"}, RequestMethod.POST, "registerOptions");
        register(mapping, endpoints, new String[]{BASE + "/api/register/verify"}, RequestMethod.POST, "registerVerify");
        register(mapping, endpoints, new String[]{BASE + "/api/login/options"}, RequestMethod.POST, "loginOptions");
        register(mapping, endpoints, new String[]{BASE + "/api/login/verify"}, RequestMethod.POST, "loginVerify");

        register(mapping, endpoints, new String[]{BASE + "/api/credentials"}, RequestMethod.GET, "credentials");
        register(mapping, endpoints, new String[]{BASE + "/api/credentials/rename"}, RequestMethod.POST, "renameCredential");
        register(mapping, endpoints, new String[]{BASE + "/api/credentials/delete"}, RequestMethod.POST, "deleteCredential");

        register(mapping, endpoints, new String[]{BASE + "/api/settings"}, RequestMethod.GET, "settingsGet");
        register(mapping, endpoints, new String[]{BASE + "/api/settings"}, RequestMethod.POST, "settingsSave");

        installCustomJsInterceptor(mapping, endpoints);

        log.info("通行密钥登录插件已启用，管理页面: {}/", BASE);
    }

    private static void register(RequestMappingHandlerMapping mapping,
                                 PasskeyEndpoints endpoints,
                                 String[] paths,
                                 RequestMethod method,
                                 String methodName) {
        try {
            Method handler = PasskeyEndpoints.class.getDeclaredMethod(
                    methodName, HttpServletRequest.class, HttpServletResponse.class);
            RequestMappingInfo info = RequestMappingInfo
                    .paths(paths)
                    .methods(method)
                    .options(mapping.getBuilderConfiguration())
                    .build();
            mapping.registerMapping(info, endpoints, handler);
        } catch (Exception e) {
            log.error("注册通行密钥接口失败 {} {}: {}", method, methodName, e.getMessage(), e);
        }
    }

    /**
     * 在 /api/custom.js 响应末尾追加引导脚本加载，内置登录页与设置页由此获得通行密钥入口
     */
    private static void installCustomJsInterceptor(RequestMappingHandlerMapping mapping, PasskeyEndpoints endpoints) {
        try {
            Field field = AbstractHandlerMapping.class.getDeclaredField("adaptedInterceptors");
            field.setAccessible(true);
            Object value = field.get(mapping);
            if (!(value instanceof List<?> raw)) {
                throw new IllegalStateException("adaptedInterceptors 类型异常: " + value);
            }
            @SuppressWarnings("unchecked")
            List<HandlerInterceptor> interceptors = (List<HandlerInterceptor>) raw;
            interceptors.add(new MappedInterceptor(new String[]{"/api/custom.js"}, new CustomJsInterceptor(endpoints)));
        } catch (Throwable e) {
            log.error("注册自定义脚本注入失败，可直接访问 {}/ 使用通行密钥", BASE, e);
        }
    }

    private static final class CustomJsInterceptor implements HandlerInterceptor {
        private final PasskeyEndpoints endpoints;

        private CustomJsInterceptor(PasskeyEndpoints endpoints) {
            this.endpoints = endpoints;
        }

        @Override
        public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) {
            if (!"GET".equalsIgnoreCase(request.getMethod())) {
                return true;
            }
            endpoints.serveCustomJs(request, response);
            return false;
        }
    }
}
