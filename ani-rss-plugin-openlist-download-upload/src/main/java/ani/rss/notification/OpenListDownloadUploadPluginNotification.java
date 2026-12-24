package ani.rss.notification;

import ani.rss.commons.FileUtils;
import ani.rss.commons.GsonStatic;
import ani.rss.entity.Ani;
import ani.rss.entity.NotificationConfig;
import ani.rss.entity.web.Header;
import ani.rss.enums.NotificationStatusEnum;
import ani.rss.enums.StringEnum;
import ani.rss.notification.openlist.OpenListConfig;
import ani.rss.notification.openlist.OpenListFileInfo;
import ani.rss.notification.openlist.OpenListUtil;
import ani.rss.entity.torrent.TorrentsInfo;
import ani.rss.service.DownloadService;
import ani.rss.util.other.TorrentUtil;
import ani.rss.util.basic.HttpReq;
import ani.rss.util.other.ConfigUtil;
import cn.hutool.core.io.FileUtil;
import cn.hutool.core.io.resource.ResourceUtil;
import cn.hutool.core.lang.Assert;
import cn.hutool.core.map.MapUtil;
import cn.hutool.core.util.ObjectUtil;
import cn.hutool.core.util.ReUtil;
import cn.hutool.core.util.StrUtil;
import cn.hutool.core.util.URLUtil;
import cn.hutool.extra.spring.SpringUtil;
import cn.hutool.http.HttpConfig;
import cn.hutool.http.HttpRequest;
import com.google.gson.JsonObject;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import wushuo.tmdb.api.entity.Tmdb;

import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Objects;
import java.util.Map;
import java.util.HashSet;
import java.util.Set;
import java.util.stream.Collectors;

/** 下载完成后按订阅的上传路径将视频与字幕发送到 OpenList，可选附带封面/背景图与 NFO。 */
@Slf4j
@Component
public class OpenListDownloadUploadPluginNotification implements BaseNotification {
    /**
     * 测试
     *
     * @param notificationConfig     通知配置
     * @param ani                    订阅
     * @param text                   通知内容
     * @param notificationStatusEnum 通知状态
     */
    @Override
    public void test(NotificationConfig notificationConfig, Ani ani, String text, NotificationStatusEnum notificationStatusEnum) {
        List<NotificationStatusEnum> statusList = notificationConfig.getStatusList();
        Assert.isTrue(statusList.contains(NotificationStatusEnum.DOWNLOAD_END), "请设置为下载完成通知");

        OpenListConfig connection = getConnection(notificationConfig.getPluginParams());

        HttpReq.get(connection.getServer() + "/api/me")
                .header(Header.AUTHORIZATION, connection.getApiKey())
                .then(res -> {
                    HttpReq.assertStatus(res);
                    JsonObject jsonObject = GsonStatic.fromJson(res.body(), JsonObject.class);
                    int code = jsonObject.get("code").getAsInt();
                    String message = jsonObject.get("message").getAsString();
                    Assert.isTrue(code == 200, message);
                });
    }

    /**
     * 发送通知
     *
     * @param notificationConfig     通知配置
     * @param ani                    订阅
     * @param text                   通知内容
     * @param notificationStatusEnum 通知状态
     * @return 是否成功
     */
    @Override
    public Boolean send(NotificationConfig notificationConfig, Ani ani, String text, NotificationStatusEnum notificationStatusEnum) {
        if (NotificationStatusEnum.DOWNLOAD_END != notificationStatusEnum) {
            log.info("OpenList下载上传 仅支持下载完成通知");
            return true;
        }

        ani = ObjectUtil.clone(ani);

        Map<String, Object> params = notificationConfig.getPluginParams();
        OpenListConfig connection = getConnection(params);
        String openListUploadPath = MapUtil.getStr(params, "openListUploadTargetPath", "/115/Media/番剧/${title}/Season ${season}");
        String openListUploadOvaPath = MapUtil.getStr(params, "openListUploadOvaTargetPath", "/115/Media/剧场版/${title}");
        boolean deleteOldEpisode = MapUtil.getBool(params, "openListUploadDeleteOldEpisode", false);
        boolean deleteLocalFile = MapUtil.getBool(params, "openListUploadDeleteLocalFile", false);
        boolean uploadImage = MapUtil.getBool(params, "openListUploadImage", false);
        boolean uploadNfo = MapUtil.getBool(params, "openListUploadNfo", false);

        // 本地位置
        DownloadService downloadService = SpringUtil.getBean(DownloadService.class);
        String localPath = downloadService.getDownloadPath(ani);

        // 单番自定义上传位置优先于插件的番剧和剧场版路径模板。
        boolean ova = ani.getOva();
        String downloadPathTemplate = ova ? openListUploadOvaPath : openListUploadPath;

        Boolean customUploadEnable = ani.getCustomUploadEnable();
        if (customUploadEnable) {
            // 自定义上传位置
            downloadPathTemplate = ani.getCustomUploadPathTarget();
        }

        String target = downloadService.getDownloadPath(ani, downloadPathTemplate);
        target = ReUtil.replaceAll(target, "^[A-z]:", "");

        // 批量下载时目录里可能有尚未下完的兄弟集，绝不能上传/删本地
        Set<String> unfinished = unfinishedFileNames(localPath);

        if (ova) {
            uploadOva(connection, localPath, target, unfinished);
            uploadExtras(connection, ani, localPath, target, true, uploadImage, uploadNfo);
            return true;
        }

        OpenListUtil openListUtil = OpenListUtil.getInstance(connection);
        if (deleteOldEpisode) {
            deleteOldEpisode(openListUtil, localPath, target, unfinished);
        }

        upload(connection, openListUtil, localPath, target, deleteLocalFile, unfinished);

        uploadExtras(connection, ani, localPath, target, false, uploadImage, uploadNfo);

        return true;
    }


    /**
     * 查询下载器中尚未完成的任务，返回其在本目录下的文件名集合。
     * 批量补番时一集完成触发通知，目录里其它集可能还在下载，
     * 这些文件是稀疏/零填充的，上传即损坏，必须跳过等各自完成通知。
     * 查询失败时返回空集，退化为仅靠文件稳定性检查。
     */
    private Set<String> unfinishedFileNames(String localPath) {
        Set<String> names = new HashSet<>();
        try {
            String normalizedLocal = new File(localPath).getCanonicalPath();
            for (TorrentsInfo info : TorrentUtil.getTorrentsInfos()) {
                if (Boolean.TRUE.equals(info.finished())) {
                    continue;
                }
                String savePath = info.getSavePath();
                if (StrUtil.isBlank(savePath)) {
                    continue;
                }
                String normalizedSave = new File(savePath).getCanonicalPath();
                if (!normalizedLocal.equals(normalizedSave)
                        && !normalizedLocal.startsWith(normalizedSave + File.separator)
                        && !normalizedSave.startsWith(normalizedLocal + File.separator)) {
                    continue;
                }
                if (Objects.isNull(info.getFilesSupplier())) {
                    continue;
                }
                for (String fileName : info.getFilesSupplier().get()) {
                    names.add(new File(fileName).getName());
                }
                log.info("下载未完成任务 {} 进度 {}%，其文件将跳过上传", info.getName(), info.getProgress());
            }
        } catch (Exception e) {
            log.warn("查询下载任务失败，仅靠文件稳定性检查: {}", e.getMessage());
        }
        return names;
    }

    /** 文件大小与修改时间在等待间隔内不变才视为写完。 */
    private boolean isStable(File file) {
        long size = file.length();
        long modified = file.lastModified();
        if (size <= 0) {
            return false;
        }
        try {
            Thread.sleep(3000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
        return file.isFile() && file.length() == size && file.lastModified() == modified;
    }

    /** 每条通知使用自己的 OpenList 地址和凭据。 */
    private OpenListConfig getConnection(Map<String, Object> params) {
        String host = MapUtil.getStr(params, "openListUploadHost", "http://127.0.0.1:5244");
        String apiKey = MapUtil.getStr(params, "openListUploadApiKey", "");
        return new OpenListConfig(StrUtil.removeSuffix(host.trim(), "/"), apiKey);
    }

    /** 上传 OVA 和剧场版目录下的视频与字幕。 */
    private void uploadOva(OpenListConfig connection, String localFilePath, String cloudFilePath, Set<String> unfinished) {
        List<File> files = FileUtils.listFileList(localFilePath);
        for (File file : files) {
            if (file.isDirectory()) {
                // 文件夹 跳过
                continue;
            }
            String name = file.getName();

            if (!FileUtils.isSubtitleFormat(name) && !FileUtils.isVideoFormat(name)) {
                // 非视频与字幕 跳过
                continue;
            }
            if (unfinished.contains(name) || !isStable(file)) {
                log.info("文件尚未下载完成，跳过上传 {}", file);
                continue;
            }

            // 开始上传
            uploadFile(connection, file.getAbsolutePath(), cloudFilePath);
        }
    }

    /** 删除云端需要被本地文件替换的旧同集文件。 */
    private void deleteOldEpisode(OpenListUtil openListUtil, String localFilePath, String cloudFilePath, Set<String> unfinished) {
        // 本地文件列表
        List<File> localFileList = FileUtils.listFileList(localFilePath)
                .stream()
                .filter(FileUtil::isFile)
                .filter(file -> !unfinished.contains(file.getName()))
                .toList();

        // 存储为MAP便于根据文件名寻找
        Map<String, File> localFileMap = localFileList.stream()
                .collect(Collectors.toMap(File::getName, i -> i));

        // 本地集数列表
        Set<String> localEpisodeSet = localFileList
                .stream()
                .map(File::getName)
                .filter(name -> FileUtils.isVideoFormat(name) || FileUtils.isSubtitleFormat(name))
                .filter(name -> ReUtil.contains(StringEnum.SEASON_REG, name))
                .map(name -> ReUtil.get(StringEnum.SEASON_REG, name, 0))
                .map(String::toUpperCase)
                .collect(Collectors.toSet());

        List<OpenListFileInfo> fileInfos = openListUtil.fsList(cloudFilePath, true);
        for (OpenListFileInfo fileInfo : fileInfos) {
            String name = fileInfo.getName();
            if (!FileUtils.isVideoFormat(name) && !FileUtils.isSubtitleFormat(name)) {
                // 非视频与字幕文件
                continue;
            }
            if (!ReUtil.contains(StringEnum.SEASON_REG, name)) {
                // 确保命名
                continue;
            }
            if (unfinished.contains(name)) {
                log.info("文件尚未下载完成，跳过删除云端旧文件 {}", name);
                continue;
            }

            if (localFileMap.containsKey(name)) {
                long cloudFileLength = fileInfo.getSize();
                long localFileLength = localFileMap.get(name).length();
                if (cloudFileLength == localFileLength) {
                    // 文件名与大小一致 跳过删除
                    continue;
                }
            }

            String episode = ReUtil.get(StringEnum.SEASON_REG, name, 0);
            episode = episode.toUpperCase();
            if (!localEpisodeSet.contains(episode)) {
                // 新位置没有旧的同集文件 不需要删除
                continue;
            }

            log.info("因洗版需要删除: {}", name);

            // 删除 洗版
            openListUtil.fsRemove(cloudFilePath, List.of(name));
        }
    }

    /** 上传番剧视频与字幕，配置允许时在上传成功后清理源文件。 */
    private void upload(OpenListConfig connection, OpenListUtil openListUtil,
                        String localFilePath, String cloudFilePath, boolean deleteLocalFile, Set<String> unfinished) {
        // 云端文件列表 存储为MAP便于根据文件名寻找
        Map<String, OpenListFileInfo> cloudFileMap = openListUtil.fsList(cloudFilePath, true)
                .stream()
                .collect(Collectors.toMap(OpenListFileInfo::getName, i -> i));

        for (File file : FileUtils.listFileList(localFilePath)) {
            if (file.isDirectory()) {
                // 过滤掉文件夹
                continue;
            }

            String name = file.getName();
            if (!FileUtils.isVideoFormat(name) && !FileUtils.isSubtitleFormat(name)) {
                // 非视频与字幕文件
                continue;
            }
            if (!ReUtil.contains(StringEnum.SEASON_REG, name)) {
                // 确保命名
                continue;
            }
            if (unfinished.contains(name)) {
                log.info("文件尚未下载完成，跳过上传 {}", file);
                continue;
            }

            if (unfinished.contains(name)) {
                log.info("文件尚未下载完成，跳过上传 {}", file);
                continue;
            }
            if (cloudFileMap.containsKey(name)) {
                long localFileLength = file.length();
                long cloudFileLength = cloudFileMap.get(name)
                        .getSize();
                if (localFileLength == cloudFileLength) {
                    // 文件名与大小一致 跳过上传
                    continue;
                }
            }

            if (!isStable(file)) {
                log.info("文件仍在写入，跳过上传 {}", file);
                continue;
            }

            log.info("文件上传: {} => {}", file, cloudFilePath);
            long sizeBefore = file.length();

            uploadFile(connection, file.getAbsolutePath(), cloudFilePath);

            if (file.length() != sizeBefore) {
                // 上传期间文件还在变，云端副本不可信，保留本地等下次通知重传
                log.warn("上传期间文件大小变化，保留本地文件 {}", file);
                continue;
            }

            if (deleteLocalFile) {
                log.info("删除本地文件 {}", file);
                FileUtil.del(file);
            }
        }
    }

    /**
     * 上传文件
     *
     * @param connection    OpenList 地址和凭据
     * @param localFilePath 本地文件位置
     * @param cloudFilePath 云端文件位置
     */
    private void uploadFile(OpenListConfig connection, String localFilePath, String cloudFilePath) {
        Assert.isTrue(FileUtil.exist(localFilePath), "文件不存在 {}", localFilePath);

        if (FileUtil.isDirectory(localFilePath)) {
            List<File> files = FileUtils.listFileList(localFilePath);
            for (File file : files) {
                uploadFile(connection, file.getAbsolutePath(), cloudFilePath);
            }
            return;
        }

        uploadFileAs(connection, new File(localFilePath), cloudFilePath, FileUtil.getName(localFilePath));
    }

    /** 以指定云端文件名上传本地文件（如封面统一命名为 poster.jpg）。 */
    private void uploadFileAs(OpenListConfig connection, File file, String cloudFilePath, String filename) {
        Assert.isTrue(file.isFile(), "文件不存在 {}", file);
        putBytes(connection, null, file, cloudFilePath, filename);
    }

    /** 上传内存中的字节内容到云端指定文件名。 */
    private void uploadBytes(OpenListConfig connection, byte[] bytes, String cloudFilePath, String filename) {
        Assert.isTrue(Objects.nonNull(bytes) && bytes.length > 0, "上传内容为空 {}", filename);
        putBytes(connection, bytes, null, cloudFilePath, filename);
    }

    private void putBytes(OpenListConfig connection, byte[] bytes, File file, String cloudFilePath, String filename) {
        String url = connection.getServer() + "/api/fs/put";
        String source = Objects.nonNull(file) ? file.getAbsolutePath() : filename;

        HttpRequest request = HttpReq
                .put(url)
                .setConfig(new HttpConfig().setBlockSize(8192))
                .timeout(1000 * 60 * 2)
                .header(Header.AUTHORIZATION, connection.getApiKey())
                .header("As-Task", "false")
                .header("File-Path", URLUtil.encode(cloudFilePath + "/" + filename))
                .contentType("application/octet-stream");
        if (Objects.nonNull(file)) {
            request.body(ResourceUtil.getResourceObj(file.getAbsolutePath()));
        } else {
            request.body(bytes);
        }
        request.then(res -> {
                    Assert.isTrue(res.isOk(), "上传失败 {} 状态码:{}", source, res.getStatus());
                    JsonObject jsonObject = GsonStatic.fromJson(res.body(), JsonObject.class);
                    int code = jsonObject.get("code").getAsInt();
                    log.info(jsonObject.toString());
                    Assert.isTrue(code == 200, "上传失败 {} 状态码:{}", source, code);

                    log.info("OpenList 上传完成 {}", filename);
                });
    }

    /**
     * 附带上传封面/背景图与 NFO。视频主流程完成后再执行，
     * 任一附带文件失败只记录日志，不影响视频上传结果。
     */
    private void uploadExtras(OpenListConfig connection, Ani ani, String localPath, String target,
                              boolean ova, boolean uploadImage, boolean uploadNfo) {
        if (!uploadImage && !uploadNfo) {
            return;
        }
        // 剧目级文件（poster/fanart/tvshow.nfo）传到剧目根目录（目标路径上一级），
        // 同集 .nfo 与 season.nfo 留在 Season 目录；剧场版目标本身即根目录。
        String showTarget = ova ? target : parentPath(target);
        // 云端已有文件大小，用于跳过未变化的附带文件；查询失败时照常上传
        Map<String, Long> cloudSizes = cloudSizes(connection, target);
        Map<String, Long> showCloudSizes = showTarget.equals(target) ? cloudSizes : cloudSizes(connection, showTarget);

        if (uploadImage) {
            try {
                uploadImages(connection, ani, localPath, showTarget, showCloudSizes);
            } catch (Exception e) {
                log.error("OpenList 上传封面/背景图失败 {}: {}", ani.getTitle(), e.getMessage(), e);
            }
        }
        if (uploadNfo) {
            try {
                uploadNfoFiles(connection, localPath, target, showTarget, ova, cloudSizes, showCloudSizes);
            } catch (Exception e) {
                log.error("OpenList 上传 NFO 失败 {}: {}", ani.getTitle(), e.getMessage(), e);
            }
        }
    }

    /** 云端目录已有文件大小，查询失败时返回空表（附带文件直接上传）。 */
    private Map<String, Long> cloudSizes(OpenListConfig connection, String path) {
        Map<String, Long> sizes = new LinkedHashMap<>();
        try {
            for (OpenListFileInfo info : OpenListUtil.getInstance(connection).fsList(path, true)) {
                if (Objects.nonNull(info.getName()) && Objects.nonNull(info.getSize())) {
                    sizes.put(info.getName(), info.getSize());
                }
            }
        } catch (Exception e) {
            log.warn("查询云端目录失败，附带文件将直接上传 {}: {}", path, e.getMessage());
        }
        return sizes;
    }

    /** 云端路径的上一级目录；已是根目录时原样返回。 */
    private String parentPath(String path) {
        String trimmed = StrUtil.removeSuffix(path, "/");
        int idx = trimmed.lastIndexOf('/');
        return idx > 0 ? trimmed.substring(0, idx) : trimmed;
    }

    private boolean alreadyUploaded(Map<String, Long> cloudSizes, String filename, long size) {
        Long cloudSize = cloudSizes.get(filename);
        if (Objects.nonNull(cloudSize) && cloudSize == size) {
            log.info("云端已存在且大小一致，跳过上传 {}", filename);
            return true;
        }
        return false;
    }

    /** 上传 poster（封面）与 fanart（背景图）到剧目根目录，单张失败不影响另一张。 */
    private void uploadImages(OpenListConfig connection, Ani ani, String localPath, String target,
                              Map<String, Long> cloudSizes) {
        try {
            uploadPoster(connection, ani, localPath, target, cloudSizes);
        } catch (Exception e) {
            log.error("OpenList 上传封面失败 {}: {}", ani.getTitle(), e.getMessage(), e);
        }
        try {
            uploadFanart(connection, ani, localPath, target, cloudSizes);
        } catch (Exception e) {
            log.error("OpenList 上传背景图失败 {}: {}", ani.getTitle(), e.getMessage(), e);
        }
    }

    private void uploadPoster(OpenListConfig connection, Ani ani, String localPath, String target,
                              Map<String, Long> cloudSizes) {
        // 1. 本地刮削的 poster / 季封面
        List<String> baseNames = new ArrayList<>(List.of("poster"));
        if (Objects.nonNull(ani.getSeason())) {
            baseNames.add("season" + String.format("%02d", ani.getSeason()) + "-poster");
        }
        File local = findLocalImage(localPath, baseNames);
        if (Objects.nonNull(local)) {
            String filename = "poster." + normalizeExt(FileUtil.extName(local));
            if (!alreadyUploaded(cloudSizes, filename, local.length())) {
                log.info("封面上传: {} => {}/{}", local, target, filename);
                uploadFileAs(connection, local, target, filename);
            }
            return;
        }

        // 2. 订阅 cover 本地缓存文件（相对 config/files/，排除默认占位图 cover.png）
        String cover = ani.getCover();
        if (StrUtil.isNotBlank(cover) && !isHttpUrl(cover) && !"cover.png".equals(cover)) {
            File coverFile = Path.of(ConfigUtil.getConfigDir().toString(), "files", cover).toFile();
            if (coverFile.isFile()) {
                String filename = "poster." + normalizeExt(FileUtil.extName(coverFile));
                if (!alreadyUploaded(cloudSizes, filename, coverFile.length())) {
                    log.info("封面上传: {} => {}/{}", coverFile, target, filename);
                    uploadFileAs(connection, coverFile, target, filename);
                }
                return;
            }
        }

        // 3. 订阅 image / cover 远程地址，其次 TMDB poster
        String url = null;
        if (isHttpUrl(ani.getImage())) {
            url = ani.getImage();
        } else if (isHttpUrl(cover)) {
            url = cover;
        } else if (Objects.nonNull(ani.getTmdb()) && StrUtil.isNotBlank(ani.getTmdb().getPosterPath())) {
            url = tmdbImageUrl(ani.getTmdb().getPosterPath());
        }
        if (StrUtil.isBlank(url)) {
            log.info("未找到封面来源，跳过 poster 上传 {}", ani.getTitle());
            return;
        }
        byte[] bytes = downloadBytes(url);
        String filename = "poster." + normalizeExt(FileUtil.extName(URLUtil.getPath(url)));
        if (!alreadyUploaded(cloudSizes, filename, bytes.length)) {
            log.info("封面上传: {} => {}/{}", url, target, filename);
            uploadBytes(connection, bytes, target, filename);
        }
    }

    private void uploadFanart(OpenListConfig connection, Ani ani, String localPath, String target,
                              Map<String, Long> cloudSizes) {
        // 1. 本地刮削的 fanart
        File local = findLocalImage(localPath, List.of("fanart"));
        if (Objects.nonNull(local)) {
            String filename = "fanart." + normalizeExt(FileUtil.extName(local));
            if (!alreadyUploaded(cloudSizes, filename, local.length())) {
                log.info("背景图上传: {} => {}/{}", local, target, filename);
                uploadFileAs(connection, local, target, filename);
            }
            return;
        }

        // 2. TMDB backdrop
        Tmdb tmdb = ani.getTmdb();
        if (Objects.isNull(tmdb) || StrUtil.isBlank(tmdb.getBackdropPath())) {
            log.info("未找到背景图来源，跳过 fanart 上传 {}", ani.getTitle());
            return;
        }
        String url = tmdbImageUrl(tmdb.getBackdropPath());
        byte[] bytes = downloadBytes(url);
        String filename = "fanart." + normalizeExt(FileUtil.extName(URLUtil.getPath(url)));
        if (!alreadyUploaded(cloudSizes, filename, bytes.length)) {
            log.info("背景图上传: {} => {}/{}", url, target, filename);
            uploadBytes(connection, bytes, target, filename);
        }
    }

    /**
     * 在本地下载目录及其父目录中查找刮削图片。
     * 刮削将 poster/fanart/tvshow.nfo 放在季目录的父目录，剧场版则与视频同目录。
     */
    private File findLocalImage(String localPath, List<String> baseNames) {
        File dir = new File(localPath);
        List<File> dirs = new ArrayList<>();
        if (Objects.nonNull(dir.getParentFile())) {
            dirs.add(dir.getParentFile());
        }
        dirs.add(dir);
        for (File d : dirs) {
            for (String baseName : baseNames) {
                for (String ext : List.of("jpg", "jpeg", "png", "webp")) {
                    File file = new File(d, baseName + "." + ext);
                    if (file.isFile() && file.length() > 0) {
                        return file;
                    }
                }
            }
        }
        return null;
    }

    /**
     * 上传同集 .nfo、season.nfo 到 Season 目录，tvshow.nfo 到剧目根目录。
     * tvshow.nfo 刮削在季目录的父目录；剧场版的电影 .nfo 与视频同目录，一并上传。
     */
    private void uploadNfoFiles(OpenListConfig connection, String localPath, String target, String showTarget,
                                boolean ova, Map<String, Long> cloudSizes, Map<String, Long> showCloudSizes) {
        Map<String, File> nfoFiles = new LinkedHashMap<>();

        for (File file : FileUtils.listFileList(localPath)) {
            if (!file.isFile()) {
                continue;
            }
            String name = file.getName();
            if (!name.toLowerCase().endsWith(".nfo")) {
                continue;
            }
            if (ova || "tvshow.nfo".equalsIgnoreCase(name) || "season.nfo".equalsIgnoreCase(name)
                    || ReUtil.contains(StringEnum.SEASON_REG, name)) {
                nfoFiles.put(name, file);
            }
        }

        File parent = new File(localPath).getParentFile();
        if (Objects.nonNull(parent)) {
            File tvShowNfo = new File(parent, "tvshow.nfo");
            if (tvShowNfo.isFile()) {
                nfoFiles.putIfAbsent("tvshow.nfo", tvShowNfo);
            }
        }

        if (nfoFiles.isEmpty()) {
            log.info("本地未找到 NFO 文件，跳过 NFO 上传 {}", localPath);
            return;
        }

        for (Map.Entry<String, File> entry : nfoFiles.entrySet()) {
            String filename = entry.getKey();
            File file = entry.getValue();
            // tvshow.nfo 是剧目级，传剧目根目录；同集/season.nfo 留 Season 目录
            boolean showLevel = !ova && "tvshow.nfo".equalsIgnoreCase(filename);
            String dest = showLevel ? showTarget : target;
            Map<String, Long> sizes = showLevel ? showCloudSizes : cloudSizes;
            try {
                if (alreadyUploaded(sizes, filename, file.length())) {
                    continue;
                }
                log.info("NFO 上传: {} => {}/{}", file, dest, filename);
                uploadFileAs(connection, file, dest, filename);
            } catch (Exception e) {
                log.error("OpenList 上传 NFO 失败 {}: {}", file, e.getMessage(), e);
            }
        }
    }

    private boolean isHttpUrl(String value) {
        return StrUtil.isNotBlank(value)
                && (value.startsWith("http://") || value.startsWith("https://"));
    }

    private String normalizeExt(String ext) {
        if (StrUtil.isBlank(ext)) {
            return "jpg";
        }
        ext = ext.toLowerCase();
        return "jpeg".equals(ext) ? "jpg" : ext;
    }

    private String tmdbImageUrl(String tmdbPath) {
        String tmdbImage = ConfigUtil.CONFIG.getTmdbImage();
        if (StrUtil.isBlank(tmdbImage)) {
            tmdbImage = "https://image.tmdb.org";
        }
        return StrUtil.removeSuffix(tmdbImage, "/") + "/t/p/original" + tmdbPath;
    }

    private byte[] downloadBytes(String url) {
        byte[] bytes = HttpReq.get(url)
                .timeout(1000 * 60)
                .thenFunction(res -> {
                    HttpReq.assertStatus(res);
                    return res.bodyBytes();
                });
        Assert.isTrue(Objects.nonNull(bytes) && bytes.length > 0, "图片下载为空 {}", url);
        return bytes;
    }
}
