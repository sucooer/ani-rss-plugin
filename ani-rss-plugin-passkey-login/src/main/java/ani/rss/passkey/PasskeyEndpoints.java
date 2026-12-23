package ani.rss.passkey;

import ani.rss.auth.AuthUtil;
import ani.rss.commons.GsonStatic;
import ani.rss.entity.web.Result;
import ani.rss.entity.web.ResultCode;
import ani.rss.exception.ResultException;
import ani.rss.service.PluginService;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.core.io.Resource;
import ani.rss.util.other.ConfigUtil;
import cn.hutool.core.util.StrUtil;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * 通行密钥 HTTP 接口与页面，由 {@link PasskeyBootstrap} 在运行期动态注册到 Spring MVC
 */
@Slf4j
public class PasskeyEndpoints {

    private static final String JSON = "application/json;charset=UTF-8";
    private static final String HTML = "text/html;charset=UTF-8";
    private static final String JAVASCRIPT = "application/javascript;charset=UTF-8";

    private final PasskeyService service = new PasskeyService();

    /* ============================ 页面与脚本 ============================ */

    public void bootstrapJs(HttpServletRequest req, HttpServletResponse resp) {
        write(resp, 200, JAVASCRIPT, resource("bootstrap.js"));
    }

    public void managePage(HttpServletRequest req, HttpServletResponse resp) {
        write(resp, 200, HTML, resource("manage.html"));
    }

    /**
     * 拦截首页（官方或第三方 WebUI 的 index.html），在 </body> 前注入 bootstrap.js。
     * 资源查找顺序与主程序 WebMvcConfig 一致：WebUI 插件资源优先，内置前端兜底。
     */
    public void indexPage(HttpServletRequest req, HttpServletResponse resp) {
        List<String> locations = new ArrayList<>();
        try {
            locations.addAll(PluginService.listWebUIResourceLocations());
        } catch (Exception e) {
            log.debug("获取 WebUI 资源位置失败: {}", e.getMessage());
        }
        locations.add("classpath:/META-INF/resources/");
        DefaultResourceLoader loader = new DefaultResourceLoader();
        for (String location : locations) {
            try {
                Resource resource = loader.getResource(location + "index.html");
                if (!resource.exists() || !resource.isReadable()) {
                    continue;
                }
                String html;
                try (InputStream in = resource.getInputStream()) {
                    html = new String(in.readAllBytes(), StandardCharsets.UTF_8);
                }
                if (!html.contains("/api/passkey/bootstrap.js")) {
                    String tag = "<script src=\"/api/passkey/bootstrap.js?v=" + pluginVersion() + "\" async></script>";
                    int bodyEnd = html.toLowerCase().lastIndexOf("</body>");
                    html = bodyEnd >= 0 ? html.substring(0, bodyEnd) + tag + html.substring(bodyEnd)
                            : html + tag;
                }
                write(resp, 200, HTML, html);
                return;
            } catch (Exception e) {
                log.debug("读取 index.html 失败 {}: {}", location, e.getMessage());
            }
        }
        write(resp, 404, HTML, "index.html not found");
    }

    /**
     * 在 /api/custom.js 响应末尾追加加载 bootstrap.js 的引导脚本，使内置登录页与管理页可一键接入
     */
    public void serveCustomJs(HttpServletRequest req, HttpServletResponse resp) {
        String customJs = "";
        try {
            customJs = StrUtil.blankToDefault(ConfigUtil.CONFIG.getCustomJs(), "");
        } catch (Exception e) {
            log.debug("读取 customJs 失败: {}", e.getMessage());
        }
        String loader = "\n;(function(){try{if(window.__aniRssPasskeyLoader){return;}window.__aniRssPasskeyLoader=true;"
                + "var s=document.createElement('script');s.src='/api/passkey/bootstrap.js?v=" + pluginVersion() + "';"
                + "s.async=true;(document.head||document.documentElement).appendChild(s);}catch(e){}})();\n";
        write(resp, 200, JAVASCRIPT, customJs + loader);
    }

    /* ============================ 公共接口 ============================ */

    public void status(HttpServletRequest req, HttpServletResponse resp) {
        result(resp, service.status());
    }

    public void registerOptions(HttpServletRequest req, HttpServletResponse resp) {
        requireAuth(req);
        result(resp, service.createRegistrationOptions(req));
    }

    public void registerVerify(HttpServletRequest req, HttpServletResponse resp) {
        requireAuth(req);
        JsonObject body = readJson(req);
        result(resp, service.completeRegistration(body));
    }

    public void loginOptions(HttpServletRequest req, HttpServletResponse resp) {
        JsonObject body = readJson(req);
        result(resp, service.createLoginOptions(req));
    }

    public void loginVerify(HttpServletRequest req, HttpServletResponse resp) {
        JsonObject body = readJson(req);
        result(resp, service.completeLogin(body));
    }

    /* ============================ 管理接口（需登录） ============================ */

    public void credentials(HttpServletRequest req, HttpServletResponse resp) {
        requireAuth(req);
        result(resp, service.listCredentials());
    }

    public void renameCredential(HttpServletRequest req, HttpServletResponse resp) {
        requireAuth(req);
        result(resp, service.renameCredential(readJson(req)));
    }

    public void deleteCredential(HttpServletRequest req, HttpServletResponse resp) {
        requireAuth(req);
        result(resp, service.deleteCredential(readJson(req)));
    }

    public void settingsGet(HttpServletRequest req, HttpServletResponse resp) {
        requireAuth(req);
        result(resp, service.getSettingsView(req));
    }

    public void settingsSave(HttpServletRequest req, HttpServletResponse resp) {
        requireAuth(req);
        result(resp, service.saveSettings(req, readJson(req)));
    }

    /* ============================ 内部实现 ============================ */

    private void requireAuth(HttpServletRequest req) {
        String token = req.getHeader("Authorization");
        if (StrUtil.isBlank(token) || !Boolean.TRUE.equals(AuthUtil.verify(token))) {
            throw new ResultException(Result.error(r -> r
                    .setCode(ResultCode.HTTP_FORBIDDEN)
                    .setMessage("登录已失效")));
        }
    }

    private JsonObject readJson(HttpServletRequest req) {
        String body;
        try {
            byte[] bytes = req.getInputStream().readAllBytes();
            if (bytes.length > 1024 * 1024) {
                throw new IllegalArgumentException("请求体过大");
            }
            body = new String(bytes, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalArgumentException("读取请求体失败");
        }
        if (StrUtil.isBlank(body)) {
            return new JsonObject();
        }
        try {
            JsonElement element = JsonParser.parseString(body);
            if (element == null || !element.isJsonObject()) {
                throw new IllegalArgumentException("请求数据格式错误");
            }
            return element.getAsJsonObject();
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("请求数据格式错误");
        }
    }

    private void result(HttpServletResponse resp, Object data) {
        Result<Object> result = Result.success(data);
        write(resp, 200, JSON, GsonStatic.toJson(result));
    }

    private void write(HttpServletResponse resp, int status, String contentType, String text) {
        try {
            byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
            resp.setStatus(status);
            resp.setContentType(contentType);
            resp.setCharacterEncoding("UTF-8");
            resp.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
            resp.setHeader("Pragma", "no-cache");
            resp.setHeader("Expires", "0");
            resp.setHeader("X-Content-Type-Options", "nosniff");
            resp.setContentLength(bytes.length);
            OutputStream out = resp.getOutputStream();
            out.write(bytes);
            out.flush();
        } catch (IOException e) {
            throw new IllegalStateException("写入响应失败: " + e.getMessage(), e);
        }
    }

    private static String resource(String name) {
        try (InputStream in = PasskeyEndpoints.class.getResourceAsStream("/ani/rss/passkey/" + name)) {
            if (in == null) {
                throw new IllegalStateException("缺少插件资源: " + name);
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("读取插件资源失败: " + name, e);
        }
    }

    private static String pluginVersion() {
        try (InputStream in = PasskeyEndpoints.class.getResourceAsStream("/plugin.json")) {
            if (in != null) {
                JsonElement element = JsonParser.parseString(new String(in.readAllBytes(), StandardCharsets.UTF_8));
                if (element.isJsonObject()) {
                    JsonElement version = element.getAsJsonObject().get("version");
                    if (version != null && !version.isJsonNull()) {
                        String v = version.getAsString();
                        if (StrUtil.isNotBlank(v)) {
                            return v;
                        }
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return "1";
    }
}
