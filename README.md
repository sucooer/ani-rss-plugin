# ani-rss-plugin

`ani-rss` 第三方外部插件工程（要求 JDK 25+，`ani-rss >= 4.1.0`，通行密钥登录插件需 `ani-rss >= 4.1.1`），目前包含两个插件：

| 模块 | 类型 | 说明 | 产物文件名 |
|:-----|:-----|:-----|:-----------|
| `ani-rss-plugin-openlist-download-upload` | `notification` | 下载完成后将视频与字幕上传到 OpenList，支持番剧和剧场版路径、洗版及上传后清理；可选附带上传封面/背景图（`poster.jpg` / `fanart.jpg`）与 NFO（同集 `.nfo`、`tvshow.nfo`） | `ani-rss-plugin-openlist-download-upload.jar` |
| `ani-rss-plugin-passkey-login` | `notification`（运行期注册 HTTP 接口） | 为 WebUI 增加 WebAuthn 通行密钥（Passkey）登录：登录页一键使用通行密钥登录，独立管理页支持注册、重命名、删除与 RP 设置 | `ani-rss-plugin-passkey-login.jar` |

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

## 通行密钥登录插件

为 ANI-RSS WebUI 增加 WebAuthn 通行密钥（Passkey）登录，账号密码登录保持可用。插件不改动主程序文件，
安装后通过运行期注册的 `/api/passkey/*` 接口与 `/api/custom.js` 注入脚本工作。

### 安装

在插件市场中安装「通行密钥登录」，或将 `ani-rss-plugin-passkey-login.jar` 放入 ani-rss 配置目录的
`plugins/` 文件夹后重启（需 `ani-rss >= 4.1.1`）。

> 插件清单类型为 `notification`（主程序外部插件仅加载 `download` / `notification` 两类代码），
> 因此会出现在「通知插件」列表中，但**无需**将其添加为通知或配置任何参数。

### 使用

1. 先用原有账号密码登录 ANI-RSS。
2. 进入 **设置 → 安全**，在「账号与登录」下方即可看到「通行密钥」区块（也可直接访问 `http://<你的地址>/api/passkey/` 使用独立管理页）。
3. 点击「添加通行密钥」，按浏览器/系统提示使用指纹、面容、PIN、安全密钥或 Bitwarden 等密码管理器完成创建（建议先命名，便于区分设备）。
4. 退出登录后，登录页会出现「使用通行密钥登录」按钮；点击后在系统弹窗或密码管理器扩展中验证即可直接登录。
5. 「设置 → 安全」的通行密钥区块与独立管理页功能一致，支持重命名、删除、刷新，以及以下设置：
   - **允许使用通行密钥登录**：关闭后登录页不再显示通行密钥按钮，登录接口也会拒绝。
   - **依赖方 ID（RP ID）** / **来源 Origin**：留空时按访问请求的域名与协议自动推导；使用反向代理或端口与浏览器地址不一致时可手动填写。
   - **依赖方显示名称**：创建通行密钥时展示的名称。

### 说明与限制

- 浏览器仅在 **HTTPS** 或 **http://localhost** 下允许创建/使用通行密钥；通过局域网 IP + HTTP 访问时无法使用。
- **Bitwarden 等密码管理器**：注册时使用显式可发现凭据（`residentKey: required`），浏览器会将请求路由到 Bitwarden 等通行密钥提供程序。若浏览器返回 `Something went wrong.`，通常是 Bitwarden 扩展未弹出/未解锁或未响应：请先点开并解锁扩展图标后再点击「添加通行密钥」；插件会自动重试一次，之后仍失败可手动再试。
- 反向代理（Nginx / Caddy 等）部署时请传递 `Host` 与 `X-Forwarded-Proto`；若提示来源不匹配，在管理页/安全页中手动填写 Origin 即可。
- 支持算法：ES256 / ES384 / ES512、RS256 / RS384 / RS512、PS256 / PS384 / PS512、EdDSA（Ed25519），覆盖 Chrome / Edge / Safari / Firefox 等主流平台的通行密钥。
- 校验内容：一次性 challenge（5 分钟有效）、Origin、RP ID 哈希、用户在场（UP）标志、断言签名与 userHandle；注册接口要求已登录鉴权。登录失败计入主程序「限制尝试次数」策略；开启「禁止多端登录」时通行密钥登录同样会顶掉旧会话。
- 凭据仅保存**公钥与元数据**（无密码、无私钥），位于配置目录 `passkey-credentials.json`。
- 注册时仅校验 `packed` 自签名证明，不校验证书链（注册本身需要管理员登录态，避免部分设备因证书链问题无法注册）。
- 修改账号密码会使已签发的登录 Token 失效，但不会删除已注册的通行密钥；如需移除请在管理页删除。

## 本地编译

插件依赖主程序产出的标准类库包（`ani-rss-application` 的 `lib` classifier，当前对应 `v4.1.1`），
编译前需先将主工程安装到本地 Maven 仓库：

```bash
# 1. 在 ani-rss v4.1.1 主工程根目录安装 lib 依赖（可跳过前端构建与测试）
mvn install -DskipTests -Dskip.installnodeandpnpm=true -Dskip.pnpm=true

# 2. 在本仓库目录编译打包
mvn clean package
```

编译产物输出至 `dist/`：
- `dist/ani-rss-plugin-openlist-download-upload.jar`
- `dist/ani-rss-plugin-passkey-login.jar`

## 许可

本仓库代码基于官方模块改造，遵循 GNU General Public License v2.0（见 [LICENSE](LICENSE)），
与上游 ani-rss 项目保持一致。
