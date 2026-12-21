package ani.rss.passkey;

import ani.rss.commons.GsonStatic;
import ani.rss.util.other.ConfigUtil;
import cn.hutool.core.io.FileUtil;
import cn.hutool.core.util.StrUtil;
import lombok.extern.slf4j.Slf4j;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * 通行密钥数据存储（config/passkey-credentials.json），读写均加锁并原子落盘
 */
@Slf4j
public final class PasskeyStore {

    private static final PasskeyStore INSTANCE = new PasskeyStore();

    private final List<PasskeyCredential> credentials = new ArrayList<>();
    private PasskeySettings settings = new PasskeySettings();
    private boolean loaded = false;

    private PasskeyStore() {
    }

    public static PasskeyStore get() {
        return INSTANCE;
    }

    public static File dataFile() {
        return new File(ConfigUtil.getConfigDir(), "passkey-credentials.json");
    }

    /**
     * 磁盘数据结构
     */
    static class Data {
        int version = 1;
        PasskeySettings settings = new PasskeySettings();
        List<PasskeyCredential> credentials = new ArrayList<>();
    }

    public synchronized void ensureLoaded() {
        if (loaded) {
            return;
        }
        loaded = true;
        File file = dataFile();
        if (!file.isFile()) {
            return;
        }
        try {
            String text = FileUtil.readUtf8String(file);
            if (StrUtil.isBlank(text)) {
                return;
            }
            Data data = GsonStatic.fromJson(text, Data.class);
            if (data == null) {
                return;
            }
            if (data.settings != null) {
                settings = data.settings;
            }
            if (data.credentials != null) {
                credentials.clear();
                for (PasskeyCredential credential : data.credentials) {
                    if (credential != null && StrUtil.isNotBlank(credential.getId())) {
                        credentials.add(credential);
                    }
                }
            }
            normalize();
        } catch (Exception e) {
            log.error("读取通行密钥数据失败 {}: {}", file, e.getMessage(), e);
        }
    }

    private void normalize() {
        if (settings == null) {
            settings = new PasskeySettings();
        }
        if (settings.getEnabled() == null) {
            settings.setEnabled(true);
        }
        if (settings.getRpId() == null) {
            settings.setRpId("");
        }
        if (settings.getOrigin() == null) {
            settings.setOrigin("");
        }
        if (StrUtil.isBlank(settings.getRpName())) {
            settings.setRpName("ANI-RSS");
        }
    }

    public synchronized PasskeySettings getSettings() {
        ensureLoaded();
        normalize();
        return settings;
    }

    public synchronized void updateSettings(PasskeySettings newSettings) {
        ensureLoaded();
        normalize();
        boolean enabled = newSettings.getEnabled() == null ? Boolean.TRUE.equals(settings.getEnabled()) : newSettings.getEnabled();
        String rpId = StrUtil.trimToEmpty(newSettings.getRpId());
        String origin = StrUtil.removeSuffix(StrUtil.trimToEmpty(newSettings.getOrigin()), "/");
        String rpName = StrUtil.blankToDefault(StrUtil.trim(newSettings.getRpName()), "ANI-RSS");
        settings = new PasskeySettings()
                .setEnabled(enabled)
                .setRpId(rpId)
                .setOrigin(origin)
                .setRpName(rpName);
        save();
    }

    public synchronized List<PasskeyCredential> list() {
        ensureLoaded();
        return new ArrayList<>(credentials);
    }

    public synchronized int count() {
        ensureLoaded();
        return credentials.size();
    }

    public synchronized PasskeyCredential find(String id) {
        ensureLoaded();
        if (StrUtil.isBlank(id)) {
            return null;
        }
        for (PasskeyCredential credential : credentials) {
            if (id.equals(credential.getId())) {
                return credential;
            }
        }
        return null;
    }

    public synchronized void add(PasskeyCredential credential) {
        ensureLoaded();
        credentials.add(credential);
        save();
    }

    public synchronized boolean remove(String id) {
        ensureLoaded();
        boolean removed = credentials.removeIf(credential -> credential.getId().equals(id));
        if (removed) {
            save();
        }
        return removed;
    }

    public synchronized boolean rename(String id, String label) {
        ensureLoaded();
        PasskeyCredential credential = find(id);
        if (credential == null) {
            return false;
        }
        credential.setLabel(label);
        save();
        return true;
    }

    /**
     * 登录成功后更新最近使用时间、签名计数器与备份状态
     */
    public synchronized void touch(String id, long signCount, boolean backupState) {
        ensureLoaded();
        PasskeyCredential credential = find(id);
        if (credential == null) {
            return;
        }
        credential.setLastUsedAt(System.currentTimeMillis());
        long storedCount = credential.getSignCount() == null ? 0L : credential.getSignCount();
        if (signCount > 0 && signCount > storedCount) {
            credential.setSignCount(signCount);
        }
        credential.setBackupState(backupState);
        save();
    }

    private void save() {
        File file = dataFile();
        File tmp = null;
        try {
            Data data = new Data();
            data.settings = settings;
            data.credentials = credentials;
            String json = GsonStatic.toJson(data);
            FileUtil.mkdir(file.getParentFile());
            tmp = new File(file.getParentFile(), file.getName() + "." + UUID.randomUUID() + ".tmp");
            Files.writeString(tmp.toPath(), json, StandardCharsets.UTF_8);
            moveReplacing(tmp, file, json);
        } catch (Exception e) {
            log.error("保存通行密钥数据失败: {}", e.getMessage(), e);
            throw new IllegalStateException("保存通行密钥数据失败: " + e.getMessage(), e);
        } finally {
            if (tmp != null && tmp.exists()) {
                FileUtil.del(tmp);
            }
        }
    }

    /**
     * 优先原子替换；Windows 下目标文件被短暂占用（杀毒/索引）时退化为重试移动，最后直接覆盖写入
     */
    private static void moveReplacing(File tmp, File file, String json) throws Exception {
        try {
            Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            return;
        } catch (Exception e) {
            log.debug("原子替换通行密钥数据失败，尝试普通移动: {}", e.getMessage());
        }
        for (int attempt = 0; attempt < 3; attempt++) {
            try {
                Files.move(tmp.toPath(), file.toPath(), StandardCopyOption.REPLACE_EXISTING);
                return;
            } catch (Exception e) {
                if (attempt == 2) {
                    break;
                }
                try {
                    Thread.sleep(30L * (attempt + 1));
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
        Files.writeString(file.toPath(), json, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
        Files.deleteIfExists(tmp.toPath());
    }
}
