package ani.rss.passkey;

import ani.rss.auth.AuthUtil;
import ani.rss.cache.CacheUtils;
import ani.rss.exception.ResultException;
import ani.rss.passkey.webauthn.AuthData;
import ani.rss.passkey.webauthn.Cbor;
import ani.rss.passkey.webauthn.CoseKey;
import ani.rss.util.other.ConfigUtil;
import cn.hutool.core.util.RandomUtil;
import cn.hutool.core.util.StrUtil;
import cn.hutool.core.thread.ThreadUtil;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 通行密钥（WebAuthn / Passkey）核心服务：注册、登录、管理
 */
@Slf4j
public class PasskeyService {

    private static final String TYPE_REGISTER = "register";
    private static final String TYPE_LOGIN = "login";
    private static final long CHALLENGE_TTL_MS = 5 * 60 * 1000L;
    private static final int CHALLENGE_MAX = 512;
    private static final long TIMEOUT_MS = 180_000L;

    private static final Set<String> ALLOWED_TRANSPORTS = Set.of("usb", "nfc", "ble", "internal", "hybrid");

    private final PasskeyStore store = PasskeyStore.get();
    private final Map<String, Pending> pending = new ConcurrentHashMap<>();

    private record Pending(String type, String challenge, String rpId, String origin, long expireAt) {
    }

    private record RpInfo(String rpId, String origin, String rpName) {
    }

    /* ============================ 状态 ============================ */

    public JsonObject status() {
        PasskeySettings settings = store.getSettings();
        JsonObject out = new JsonObject();
        out.addProperty("enabled", Boolean.TRUE.equals(settings.getEnabled()));
        out.addProperty("count", store.count());
        return out;
    }

    /* ============================ 注册 ============================ */

    public JsonObject createRegistrationOptions(HttpServletRequest req) {
        PasskeySettings settings = store.getSettings();
        RpInfo rp = resolveRp(req);
        String username = currentUsername();
        String challenge = newChallenge(TYPE_REGISTER, rp);

        JsonObject out = new JsonObject();
        out.addProperty("challenge", challenge);

        JsonObject rpObj = new JsonObject();
        rpObj.addProperty("id", rp.rpId);
        rpObj.addProperty("name", rp.rpName);
        out.add("rp", rpObj);

        JsonObject user = new JsonObject();
        user.addProperty("id", userHandle(username));
        user.addProperty("name", username);
        user.addProperty("displayName", username);
        out.add("user", user);

        JsonArray params = new JsonArray();
        for (int alg : new int[]{CoseKey.ALG_ES256, CoseKey.ALG_RS256, CoseKey.ALG_EDDSA}) {
            JsonObject param = new JsonObject();
            param.addProperty("type", "public-key");
            param.addProperty("alg", alg);
            params.add(param);
        }
        out.add("pubKeyCredParams", params);
        out.addProperty("timeout", TIMEOUT_MS);
        out.addProperty("attestation", "none");

        JsonObject selection = new JsonObject();
        // 显式声明可发现凭据（Passkey），让 Chrome 将请求路由到 Bitwarden / iCloud / Windows Hello 等通行密钥提供程序
        selection.addProperty("residentKey", "required");
        selection.addProperty("requireResidentKey", true);
        selection.addProperty("userVerification", "preferred");
        out.add("authenticatorSelection", selection);

        JsonArray exclude = new JsonArray();
        for (PasskeyCredential credential : store.list()) {
            JsonObject item = new JsonObject();
            item.addProperty("type", "public-key");
            item.addProperty("id", credential.getId());
            if (credential.getTransports() != null && !credential.getTransports().isEmpty()) {
                JsonArray transports = new JsonArray();
                credential.getTransports().forEach(transports::add);
                item.add("transports", transports);
            }
            exclude.add(item);
        }
        out.add("excludeCredentials", exclude);
        return out;
    }

    public JsonObject completeRegistration(JsonObject body) {
        JsonObject response = obj(body, "response");
        if (response == null) {
            throw new IllegalArgumentException("缺少凭据响应");
        }
        byte[] clientDataJson = decodeB64Url(str(response, "clientDataJSON"), "clientDataJSON");
        byte[] attestationObject = decodeB64Url(str(response, "attestationObject"), "attestationObject");
        JsonObject clientData = parseClientData(clientDataJson);
        if (!"webauthn.create".equals(str(clientData, "type"))) {
            throw new IllegalArgumentException("凭据类型不正确");
        }
        Pending p = takePending(str(clientData, "challenge"), TYPE_REGISTER, clientData);

        Map<?, ?> attestation = decodeCborMap(attestationObject, "attestationObject");
        byte[] authDataBytes = bytes(attestation.get("authData"));
        if (authDataBytes == null) {
            throw new IllegalArgumentException("证明对象缺少 authData");
        }
        AuthData authData = AuthData.parse(authDataBytes);
        if (!authData.attestedCredentialData() || authData.getCredentialId() == null || authData.getCoseKey() == null) {
            throw new IllegalArgumentException("凭据未包含公钥数据");
        }
        if (!authData.userPresent()) {
            throw new IllegalArgumentException("未检测到用户在场");
        }
        if (!MessageDigest.isEqual(authData.getRpIdHash(), sha256(p.rpId))) {
            throw new IllegalArgumentException("RP ID 不匹配");
        }
        String credentialId = b64url(authData.getCredentialId());
        String bodyId = str(body, "id");
        if (!StrUtil.isBlank(bodyId)) {
            String bodyIdCanonical = b64url(decodeB64Url(bodyId, "id"));
            if (!credentialId.equals(bodyIdCanonical)) {
                throw new IllegalArgumentException("凭据 ID 不一致");
            }
        }
        CoseKey coseKey = CoseKey.parse(authData.getCoseKey());
        Object fmtObj = attestation.get("fmt");
        String fmt = fmtObj instanceof String s && StrUtil.isNotBlank(s) ? s : "none";
        verifyAttestation(fmt, attestation.get("attStmt"), authData, coseKey, clientDataJson);

        if (store.find(credentialId) != null) {
            throw new IllegalArgumentException("该通行密钥已注册");
        }
        String username = currentUsername();
        PasskeyCredential credential = new PasskeyCredential()
                .setId(credentialId)
                .setPublicKey(b64url(authData.getCoseKey()))
                .setAlgorithm(coseKey.getAlgorithm())
                .setUserId(userHandle(username))
                .setUsername(username)
                .setLabel(sanitizeLabel(str(body, "name"), store.count() + 1, true))
                .setAaguid(authData.getAaguid())
                .setAttestationFormat(fmt)
                .setTransports(transports(response))
                .setBackupEligible(authData.backupEligible())
                .setBackupState(authData.backupState())
                .setUvInitialized(authData.userVerified())
                .setCreatedAt(System.currentTimeMillis())
                .setLastUsedAt(0L)
                .setSignCount(authData.getSignCount());
        store.add(credential);
        log.info("已注册通行密钥 {} ({}) 格式: {} 算法: {}", credential.getLabel(), credentialId, fmt, coseKey.getDescription());
        return view(credential);
    }

    /**
     * 注册时已通过管理员登录鉴权，仅对 packed 自签名证明做校验，其余格式记录后放行
     */
    private void verifyAttestation(String fmt, Object attStmtObj, AuthData authData, CoseKey coseKey, byte[] clientDataJson) {
        if (!"packed".equals(fmt) || !(attStmtObj instanceof Map<?, ?> stmt)) {
            return;
        }
        byte[] sig = bytes(stmt.get("sig"));
        Long alg = asLong(stmt.get("alg"));
        boolean hasX5c = stmt.get("x5c") != null;
        if (!hasX5c && sig != null && alg != null && alg.intValue() == coseKey.getAlgorithm()) {
            byte[] signed = concat(authData.getRaw(), sha256(clientDataJson));
            if (!coseKey.verify(signed, sig)) {
                throw new IllegalArgumentException("证明签名校验失败");
            }
        }
    }

    /* ============================ 登录 ============================ */

    public JsonObject createLoginOptions(HttpServletRequest req) {
        AuthUtil.limitLoginAttempts(false);
        PasskeySettings settings = store.getSettings();
        if (!Boolean.TRUE.equals(settings.getEnabled())) {
            throw new IllegalArgumentException("已关闭通行密钥登录");
        }
        List<PasskeyCredential> credentials = store.list();
        if (credentials.isEmpty()) {
            throw new IllegalArgumentException("尚未注册通行密钥，请先登录后在「通行密钥管理」中添加");
        }
        RpInfo rp = resolveRp(req);
        String challenge = newChallenge(TYPE_LOGIN, rp);

        JsonObject out = new JsonObject();
        out.addProperty("challenge", challenge);
        out.addProperty("rpId", rp.rpId);
        out.addProperty("timeout", TIMEOUT_MS);
        out.addProperty("userVerification", "preferred");

        JsonArray allow = new JsonArray();
        for (PasskeyCredential credential : credentials) {
            JsonObject item = new JsonObject();
            item.addProperty("type", "public-key");
            item.addProperty("id", credential.getId());
            if (credential.getTransports() != null && !credential.getTransports().isEmpty()) {
                JsonArray transports = new JsonArray();
                credential.getTransports().forEach(transports::add);
                item.add("transports", transports);
            }
            allow.add(item);
        }
        out.add("allowCredentials", allow);
        return out;
    }

    public JsonObject completeLogin(JsonObject body) {
        AuthUtil.limitLoginAttempts(false);
        try {
            return doCompleteLogin(body);
        } catch (IllegalArgumentException e) {
            String message = StrUtil.blankToDefault(e.getMessage(), "通行密钥验证失败");
            log.warn("通行密钥登录失败 ip: {} 原因: {}", AuthUtil.getIp(), message);
            // 达到上限时此处会抛出「失败次数过多」的 ResultException
            AuthUtil.limitLoginAttempts(true);
            ThreadUtil.sleep(RandomUtil.randomInt(200, 600));
            throw ResultException.exception(message);
        }
    }

    private JsonObject doCompleteLogin(JsonObject body) {
        PasskeySettings settings = store.getSettings();
        if (!Boolean.TRUE.equals(settings.getEnabled())) {
            throw new IllegalArgumentException("已关闭通行密钥登录");
        }
        JsonObject response = obj(body, "response");
        if (response == null) {
            throw new IllegalArgumentException("缺少凭据响应");
        }
        byte[] clientDataJson = decodeB64Url(str(response, "clientDataJSON"), "clientDataJSON");
        byte[] authDataBytes = decodeB64Url(str(response, "authenticatorData"), "authenticatorData");
        byte[] signature = decodeB64Url(str(response, "signature"), "signature");

        JsonObject clientData = parseClientData(clientDataJson);
        if (!"webauthn.get".equals(str(clientData, "type"))) {
            throw new IllegalArgumentException("凭据类型不正确");
        }
        Pending p = takePending(str(clientData, "challenge"), TYPE_LOGIN, clientData);

        String credentialId = canonicalCredentialId(body);
        PasskeyCredential credential = store.find(credentialId);
        if (credential == null) {
            throw new IllegalArgumentException("未找到对应的通行密钥");
        }
        AuthData authData = AuthData.parse(authDataBytes);
        if (!authData.userPresent()) {
            throw new IllegalArgumentException("未检测到用户在场");
        }
        if (!MessageDigest.isEqual(authData.getRpIdHash(), sha256(p.rpId))) {
            throw new IllegalArgumentException("RP ID 不匹配");
        }
        CoseKey coseKey = CoseKey.parse(decodeB64Url(credential.getPublicKey(), "publicKey"));
        if (credential.getAlgorithm() == null || coseKey.getAlgorithm() != credential.getAlgorithm()) {
            throw new IllegalArgumentException("公钥算法不匹配");
        }
        byte[] signed = concat(authDataBytes, sha256(clientDataJson));
        if (!coseKey.verify(signed, signature)) {
            throw new IllegalArgumentException("签名校验失败");
        }
        String userHandle = str(response, "userHandle");
        if (!StrUtil.isBlank(userHandle)) {
            String canonicalHandle = b64url(decodeB64Url(userHandle, "userHandle"));
            if (!canonicalHandle.equals(credential.getUserId())) {
                throw new IllegalArgumentException("用户句柄不匹配");
            }
        }
        store.touch(credentialId, authData.getSignCount(), authData.backupState());

        clearLimitLoginAttempts();
        String token = AuthUtil.getToken();
        log.info("通行密钥登录成功 {} ({}) ip: {}", credential.getUsername(), credential.getLabel(), AuthUtil.getIp());

        String username = currentUsername();
        JsonObject out = new JsonObject();
        out.addProperty("token", token);
        out.addProperty("username", username);
        out.addProperty("label", credential.getLabel());
        return out;
    }

    private String canonicalCredentialId(JsonObject body) {
        String id = str(body, "id");
        if (StrUtil.isBlank(id)) {
            String rawId = str(body, "rawId");
            if (StrUtil.isBlank(rawId)) {
                throw new IllegalArgumentException("缺少凭据 ID");
            }
            return b64url(decodeB64Url(rawId, "rawId"));
        }
        return b64url(decodeB64Url(id, "id"));
    }

    /* ============================ 管理 ============================ */

    public JsonArray listCredentials() {
        JsonArray array = new JsonArray();
        for (PasskeyCredential credential : store.list()) {
            array.add(view(credential));
        }
        return array;
    }

    public JsonObject renameCredential(JsonObject body) {
        String id = str(body, "id");
        if (StrUtil.isBlank(id)) {
            throw new IllegalArgumentException("缺少凭据 ID");
        }
        String label = sanitizeLabel(str(body, "label"), store.count() + 1, false);
        if (!store.rename(id, label)) {
            throw new IllegalArgumentException("通行密钥不存在");
        }
        PasskeyCredential credential = store.find(id);
        return credential == null ? new JsonObject() : view(credential);
    }

    public JsonObject deleteCredential(JsonObject body) {
        String id = str(body, "id");
        if (StrUtil.isBlank(id)) {
            throw new IllegalArgumentException("缺少凭据 ID");
        }
        if (!store.remove(id)) {
            throw new IllegalArgumentException("通行密钥不存在");
        }
        JsonObject out = new JsonObject();
        out.addProperty("deleted", true);
        return out;
    }

    public JsonObject getSettingsView(HttpServletRequest req) {
        PasskeySettings settings = store.getSettings();
        RpInfo rp = resolveRp(req);
        JsonObject out = new JsonObject();
        out.addProperty("enabled", Boolean.TRUE.equals(settings.getEnabled()));
        out.addProperty("rpId", StrUtil.nullToEmpty(settings.getRpId()));
        out.addProperty("origin", StrUtil.nullToEmpty(settings.getOrigin()));
        out.addProperty("rpName", StrUtil.nullToEmpty(settings.getRpName()));
        out.addProperty("currentRpId", rp.rpId);
        out.addProperty("currentOrigin", rp.origin);
        return out;
    }

    public JsonObject saveSettings(HttpServletRequest req, JsonObject body) {
        Boolean enabled = body.has("enabled") && !body.get("enabled").isJsonNull() ? body.get("enabled").getAsBoolean() : null;
        String rpId = StrUtil.trimToEmpty(str(body, "rpId"));
        String origin = StrUtil.removeSuffix(StrUtil.trimToEmpty(str(body, "origin")), "/");
        String rpName = StrUtil.trimToEmpty(str(body, "rpName"));

        if (!rpId.isEmpty()) {
            if (!rpId.matches("^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(\\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")) {
                throw new IllegalArgumentException("RP ID 格式不正确，应为域名（如 ani.example.com）或 localhost");
            }
            rpId = rpId.toLowerCase(Locale.ROOT);
        }
        String originHost = null;
        if (!origin.isEmpty()) {
            try {
                URI uri = URI.create(origin);
                String scheme = uri.getScheme();
                if (scheme == null || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))) {
                    throw new IllegalArgumentException("Origin 必须以 http:// 或 https:// 开头");
                }
                originHost = uri.getHost();
                if (StrUtil.isBlank(originHost)) {
                    throw new IllegalArgumentException("Origin 缺少主机名");
                }
                if ((uri.getRawPath() != null && !uri.getRawPath().isEmpty() && !"/".equals(uri.getRawPath()))
                        || uri.getRawQuery() != null || uri.getRawFragment() != null) {
                    throw new IllegalArgumentException("Origin 只能包含协议、主机与端口");
                }
                origin = scheme.toLowerCase(Locale.ROOT) + "://" + uri.getRawAuthority();
            } catch (IllegalArgumentException e) {
                throw e;
            } catch (Exception e) {
                throw new IllegalArgumentException("Origin 格式不正确");
            }
        }
        if (!rpId.isEmpty() && originHost != null) {
            String host = originHost.toLowerCase(Locale.ROOT);
            if (!host.equals(rpId) && !host.endsWith("." + rpId)) {
                throw new IllegalArgumentException("RP ID 必须与 Origin 的主机名一致或为其上级域名");
            }
        }
        if (rpName.length() > 64) {
            rpName = rpName.substring(0, 64);
        }
        store.updateSettings(new PasskeySettings()
                .setEnabled(enabled)
                .setRpId(rpId)
                .setOrigin(origin)
                .setRpName(rpName));
        log.info("已更新通行密钥设置 enabled: {} rpId: {} origin: {}", enabled, rpId, origin);
        return getSettingsView(req);
    }

    /* ============================ 内部工具 ============================ */

    private JsonObject view(PasskeyCredential credential) {
        JsonObject out = new JsonObject();
        out.addProperty("id", credential.getId());
        out.addProperty("label", credential.getLabel());
        out.addProperty("username", credential.getUsername());
        out.addProperty("algorithm", credential.getAlgorithm());
        out.addProperty("backupEligible", Boolean.TRUE.equals(credential.getBackupEligible()));
        out.addProperty("backupState", Boolean.TRUE.equals(credential.getBackupState()));
        out.addProperty("uvInitialized", Boolean.TRUE.equals(credential.getUvInitialized()));
        out.addProperty("createdAt", credential.getCreatedAt() == null ? 0L : credential.getCreatedAt());
        out.addProperty("lastUsedAt", credential.getLastUsedAt() == null ? 0L : credential.getLastUsedAt());
        out.addProperty("signCount", credential.getSignCount() == null ? 0L : credential.getSignCount());
        JsonArray transports = new JsonArray();
        if (credential.getTransports() != null) {
            credential.getTransports().forEach(transports::add);
        }
        out.add("transports", transports);
        return out;
    }

    private String newChallenge(String type, RpInfo rp) {
        long now = System.currentTimeMillis();
        pending.entrySet().removeIf(entry -> entry.getValue().expireAt < now);
        if (pending.size() >= CHALLENGE_MAX) {
            pending.entrySet().stream()
                    .min(Comparator.comparingLong(entry -> entry.getValue().expireAt))
                    .ifPresent(entry -> pending.remove(entry.getKey()));
        }
        byte[] random = new byte[32];
        RandomUtil.getRandom().nextBytes(random);
        String challenge = b64url(random);
        pending.put(challenge, new Pending(type, challenge, rp.rpId, rp.origin, now + CHALLENGE_TTL_MS));
        return challenge;
    }

    private Pending takePending(String challenge, String expectedType, JsonObject clientData) {
        if (StrUtil.isBlank(challenge)) {
            throw new IllegalArgumentException("缺少 challenge");
        }
        Pending p = pending.remove(challenge);
        long now = System.currentTimeMillis();
        if (p == null || !expectedType.equals(p.type) || p.expireAt < now) {
            throw new IllegalArgumentException("请求已过期，请重新发起");
        }
        if (!p.challenge.equals(str(clientData, "challenge"))) {
            throw new IllegalArgumentException("challenge 不匹配");
        }
        String origin = str(clientData, "origin");
        if (origin == null || !p.origin.equalsIgnoreCase(origin)) {
            throw new IllegalArgumentException("来源 Origin 不匹配，当前期望 " + p.origin);
        }
        JsonElement crossOrigin = clientData.get("crossOrigin");
        if (crossOrigin != null && !crossOrigin.isJsonNull() && crossOrigin.getAsBoolean()) {
            throw new IllegalArgumentException("不支持跨域通行密钥请求");
        }
        return p;
    }

    private JsonObject parseClientData(byte[] clientDataJson) {
        String text = new String(clientDataJson, StandardCharsets.UTF_8);
        JsonElement element;
        try {
            element = JsonParser.parseString(text);
        } catch (Exception e) {
            throw new IllegalArgumentException("clientDataJSON 解析失败");
        }
        if (element == null || !element.isJsonObject()) {
            throw new IllegalArgumentException("clientDataJSON 格式错误");
        }
        JsonObject clientData = element.getAsJsonObject();
        if (StrUtil.isBlank(str(clientData, "type"))
                || StrUtil.isBlank(str(clientData, "challenge"))
                || StrUtil.isBlank(str(clientData, "origin"))) {
            throw new IllegalArgumentException("clientDataJSON 缺少必要字段");
        }
        return clientData;
    }

    private RpInfo resolveRp(HttpServletRequest req) {
        PasskeySettings settings = store.getSettings();
        String scheme = req.getScheme();
        String proto = req.getHeader("X-Forwarded-Proto");
        if (StrUtil.isNotBlank(proto)) {
            String first = proto.split(",")[0].trim().toLowerCase(Locale.ROOT);
            if ("http".equals(first) || "https".equals(first)) {
                scheme = first;
            }
        }
        String host = firstHeaderValue(req.getHeader("X-Forwarded-Host"));
        if (StrUtil.isBlank(host)) {
            host = firstHeaderValue(req.getHeader("Host"));
        }
        if (StrUtil.isBlank(host)) {
            String serverName = req.getServerName();
            int port = req.getServerPort();
            boolean defaultPort = ("http".equalsIgnoreCase(scheme) && port == 80)
                    || ("https".equalsIgnoreCase(scheme) && port == 443);
            host = defaultPort ? serverName : serverName + ":" + port;
        }
        host = host.trim();
        String hostName = stripPort(host);
        String configuredRpId = StrUtil.trimToEmpty(settings.getRpId());
        String rpId = configuredRpId.isEmpty() ? hostName.toLowerCase(Locale.ROOT) : configuredRpId.toLowerCase(Locale.ROOT);
        String configuredOrigin = StrUtil.trimToEmpty(settings.getOrigin());
        String origin = configuredOrigin.isEmpty() ? scheme + "://" + host : StrUtil.removeSuffix(configuredOrigin, "/");
        String rpName = StrUtil.blankToDefault(settings.getRpName(), "ANI-RSS");
        return new RpInfo(rpId, origin, rpName);
    }

    private static String firstHeaderValue(String value) {
        if (StrUtil.isBlank(value)) {
            return "";
        }
        return value.split(",")[0].trim();
    }

    private static String stripPort(String host) {
        String value = host.trim();
        if (value.startsWith("[")) {
            int end = value.indexOf(']');
            return end > 0 ? value.substring(0, end + 1) : value;
        }
        int first = value.indexOf(':');
        if (first > 0 && first == value.lastIndexOf(':')) {
            return value.substring(0, first);
        }
        return value;
    }

    private String currentUsername() {
        try {
            return StrUtil.blankToDefault(ConfigUtil.CONFIG.getLogin().getUsername(), "admin");
        } catch (Exception e) {
            return "admin";
        }
    }

    private static String userHandle(String username) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(("ani-rss-passkey:" + username).getBytes(StandardCharsets.UTF_8));
            byte[] id = new byte[16];
            System.arraycopy(hash, 0, id, 0, 16);
            return b64url(id);
        } catch (Exception e) {
            throw new IllegalStateException("生成用户句柄失败", e);
        }
    }

    private static String sanitizeLabel(String raw, int index, boolean allowDefault) {
        String label = raw == null ? "" : raw.replaceAll("\\p{Cntrl}", "").trim();
        if (label.codePointCount(0, label.length()) > 48) {
            label = label.substring(0, label.offsetByCodePoints(0, 48));
        }
        if (label.isEmpty() && allowDefault) {
            label = "通行密钥 " + index;
        }
        if (label.isEmpty()) {
            throw new IllegalArgumentException("名称不能为空");
        }
        return label;
    }

    private static List<String> transports(JsonObject response) {
        Set<String> result = new LinkedHashSet<>();
        JsonElement element = response.get("transports");
        if (element != null && element.isJsonArray()) {
            for (JsonElement item : element.getAsJsonArray()) {
                if (item != null && item.isJsonPrimitive() && item.getAsJsonPrimitive().isString()) {
                    String value = item.getAsString().toLowerCase(Locale.ROOT);
                    if (ALLOWED_TRANSPORTS.contains(value)) {
                        result.add(value);
                    }
                }
            }
        }
        return new ArrayList<>(result);
    }

    private void clearLimitLoginAttempts() {
        String ip = AuthUtil.getIp();
        String key = "LimitLoginAttempts#" + ip;
        if (CacheUtils.containsKey(key)) {
            CacheUtils.remove(key);
        }
    }

    private static Map<?, ?> decodeCborMap(byte[] bytes, String field) {
        Object decoded;
        try {
            decoded = Cbor.decode(bytes);
        } catch (Exception e) {
            throw new IllegalArgumentException(field + " 解析失败: " + e.getMessage());
        }
        if (!(decoded instanceof Map<?, ?> map)) {
            throw new IllegalArgumentException(field + " 格式错误");
        }
        return map;
    }

    private static JsonObject obj(JsonObject parent, String key) {
        JsonElement element = parent.get(key);
        if (element == null || element.isJsonNull() || !element.isJsonObject()) {
            return null;
        }
        return element.getAsJsonObject();
    }

    private static String str(JsonObject object, String key) {
        JsonElement element = object.get(key);
        if (element == null || element.isJsonNull() || !element.isJsonPrimitive()) {
            return null;
        }
        return element.getAsString();
    }

    private static Long asLong(Object value) {
        if (value instanceof Number number) {
            return number.longValue();
        }
        return null;
    }

    private static byte[] bytes(Object value) {
        if (value instanceof byte[] buffer) {
            return buffer;
        }
        return null;
    }

    private static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 不可用", e);
        }
    }

    private static byte[] sha256(String text) {
        return sha256(text.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] result = new byte[a.length + b.length];
        System.arraycopy(a, 0, result, 0, a.length);
        System.arraycopy(b, 0, result, a.length, b.length);
        return result;
    }

    private static byte[] decodeB64Url(String value, String field) {
        if (StrUtil.isBlank(value)) {
            throw new IllegalArgumentException("缺少 " + field);
        }
        try {
            return Base64.getUrlDecoder().decode(value.trim());
        } catch (Exception e) {
            throw new IllegalArgumentException(field + " 不是有效的 base64url 数据");
        }
    }

    private static String b64url(byte[] bytes) {
        Objects.requireNonNull(bytes, "bytes");
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
