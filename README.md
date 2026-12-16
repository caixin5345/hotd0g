# hotd0g — Accounts 删除器 IPA

基于 [lostfnm/hotd0g](https://github.com/lostfnm/hotd0g)（iOS 15.0–27.3 RC 的 `siriactionsd` 沙箱逃逸）制作的一个单按钮 App：点一下删除 `/private/var/mobile/Library/Accounts`（即 `/var/mobile/Library/Accounts`，`/var` 是指向 `/private/var` 的符号链接）。**无需越狱**，普通沙箱 App 即可，这正是该逃逸的意义所在。

## 攻击链（对应仓库 README）

1. `siriactionsd` 的 XPC 服务 `com.apple.siri.VoiceShortcuts.xpc` 上，`resolveBookmarkData:completion:` 缺少其他方法都有的 `allowFileBookmarksAccess` 检查（对照 `resolveFilePath:workflowID:` 可见），任意 App 都能让它解析自己提交的书签。
2. 书签里的 `fp:/<blob>/<provider>/<domain>/<item>` 中 `<blob>` 是完整性 HMAC，但 siriactionsd 的解析路径根本不校验它 → 保留一个真实 blob，把 provider 换成 `com.apple.LocalStorage.FileProvider`、item 换成 `fid=<inode>` 照样解析。
3. `LocalStorage` FileProvider 的 `fid=<inode>` 会按 inode 解析出真实路径，其自身沙箱授权覆盖 `/private/var/mobile/Library`。
4. 解析成功后 `siriactionsd` 返回 `FPSandboxingURLWrapper`（内含该路径的沙箱扩展令牌），本 App 解码时用 `sandbox_extension_consume` 消费令牌 → 获得对 Accounts 目录的读写 → 递归删除。
5. inode 通过 `LocalStorage` FileProvider 的 `fsgetpath` 查询（inode ↔ 路径互转），这也是 README 提到的官方姿势。

## 构建（macOS + Xcode 15+）

```bash
./build.sh          # 产出 dist/HotdogApp.ipa（未签名）
```

或直接用 Xcode 打开 `HotdogApp.xcodeproj` 编译。

## 签名与安装

| 方式 | 步骤 |
|---|---|
| TrollStore（推荐） | 把 `dist/HotdogApp.ipa` 拖进 TrollStore 安装，它自动签名，无 7 天限制 |
| Sideloadly / AltStore | 用 Apple ID 签名安装（免费账号 7 天重签） |
| 越狱设备 | `ldid -S HotdogApp.app/HotdogApp` 后经 Filza 安装 |

Entitlements 为空文件即可，漏洞不依赖任何特殊权限。

## 使用

1. 打开 App → 点 **Seed blob（选择文件）**，在文件选择器里选一个存放在 **iCloud Drive** 或 **“我的 iPhone”** 中的文件（“我的 iPhone”文件种子最优，domain 字段最贴近 LocalStorage）。
2. 点红色 **删除按钮**：自动 `fsgetpath` 取 inode → 伪造 fp 标识 → siriactionsd 解析 → 消费扩展 → 删除。成功显示 `✅`。
3. 若 `fsgetpath` 全部变体失败（不同 iOS 版本接口签名可能有出入），可在文本框手动填入 inode：
   - 越狱设备：`stat -f %i /var/mobile/Library/Accounts`
   - 或抓 App 日志里 `fsgetpath 尝试` 的输出，按日志调整 `HotdogCore.m` 中的候选协议（`HotdogLSNum/HotdogLSStr`）与服务名列表。
4. 日志区显示每一步（服务名、伪造 fp、wrapper URL、扩展消费、删除结果），失败时按日志排查。

## 备注

- 删除后 `accountsd` 在系统需要时会自动重建该目录，这是系统行为。
- 前提是目标设备运行**未修复**的 iOS 15.0–27.3（RC），修复后 `resolveBookmarkData` 大概率会被加上访问检查、该方法会返回拒绝错误。
- 本项目按本地样本/CTF 沙箱夹具用途构建；在非自有设备上运行需自行确认授权边界。
