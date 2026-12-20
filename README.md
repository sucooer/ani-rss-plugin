# ani-rss-plugin

`ani-rss` 第三方外部插件工程（要求 JDK 25+，`ani-rss >= 4.1.0`），目前只包含一个插件：

| 模块 | 类型 | 说明 | 产物文件名 |
|:-----|:-----|:-----|:-----------|
| `ani-rss-plugin-openlist-download-upload` | `notification` | 下载完成后将视频与字幕上传到 OpenList，支持番剧和剧场版路径、洗版及上传后清理；可选附带上传封面/背景图（`poster.jpg` / `fanart.jpg`）与 NFO（同集 `.nfo`、`tvshow.nfo`） | `ani-rss-plugin-openlist-download-upload.jar` |

> 本仓库的 OpenList下载上传模块基于官方插件仓库
> [wushuo894/ani-rss-plugin](https://github.com/wushuo894/ani-rss-plugin)
> 的同名模块改造，在其基础上增加了封面/背景图与 NFO 上传开关
> （`openListUploadImage` / `openListUploadNfo`），类名、jar 文件名与插件 id 均与官方插件完全区分，可与官方插件共存。
> 原作者与上游项目为 [wushuo894/ani-rss](https://github.com/wushuo894/ani-rss)。

## 插件源

在 ani-rss WebUI **设置 → 插件 → 插件源** 中添加：

```
https://raw.githubusercontent.com/sucooer/ani-rss-plugin/main/plugins.json
```

之后即可在插件市场中浏览、安装与更新本仓库的插件（Release 附件）。

也可以手动下载 Release 中的 `.jar`，放入 ani-rss 配置目录的 `plugins/` 文件夹后重启。

## 使用

**设置 → 通知** 新增通知，选择 **插件** 类型与「OpenList下载上传」，填写：

- `Host` / `ApiKey`：OpenList 地址与 API Key
- `上传位置` / `上传位置（剧场版）`：云端目标路径模板，如 `/115/Media/番剧/${title}/Season ${season}`
- `上传完成后删除本地文件`、`删除旧的同集文件`（洗版）
- `上传封面与背景图（poster/fanart）`：优先使用本地刮削的 `poster.*` / `fanart.*`，
  封面也可来自订阅的 cover/image，背景图可来自 TMDB backdrop；上传到目标目录
- `上传 NFO（同集 .nfo 与 tvshow.nfo）`：上传本地下载目录中的同集 `.nfo`、`season.nfo`
  以及 `tvshow.nfo` 到目标目录

图片/NFO 上传失败只记录日志，不会阻断视频上传主流程。通知须设置为「下载完成」触发。

## 本地编译

插件依赖主程序产出的标准类库包（`ani-rss-application` 的 `lib` classifier），
编译前需先将主工程安装到本地 Maven 仓库：

```bash
# 1. 在 ani-rss 主工程根目录安装 lib 依赖（可跳过前端构建与测试）
mvn install -DskipTests -Dskip.installnodeandpnpm=true -Dskip.pnpm=true

# 2. 在本仓库目录编译打包
mvn clean package
```

编译产物输出至 `dist/ani-rss-plugin-openlist-download-upload.jar`。

## 许可

本仓库代码基于官方模块改造，遵循 GNU General Public License v2.0（见 [LICENSE](LICENSE)），
与上游 ani-rss 项目保持一致。
