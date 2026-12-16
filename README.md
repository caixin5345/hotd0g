# FileHound + hotd0g：顶部一键删除 /var/mobile/Library/Accounts

给你桌面上的 `FileHound-1.2.ipa` 注入一个 **dylib**（hotd0g 沙箱逃逸核心，移植自 [lostfnm/hotd0g](https://github.com/lostfnm/hotd0g) 官方 PoC，GPLv3），打开 FileHound 后**屏幕最上方**会出现一个红色按钮：

> 🗑 删除 /var/mobile/Library/Accounts

点一下走完整链：连接 `siriactionsd` → 引导授权 `Mobile Documents` → 自动生成 carrier 书签（**无需手动选文件**）→ `fsgetpath` 系统调用扫 inode 表（≤10 秒，App 启动时已在后台预热）→ 伪造 `fp:/<blob>/com.apple.FileProvider.LocalStorage//fid=<inode>` 书签 → 消费沙箱扩展 → 递归删除目标目录。**无需越狱、无需任何用户交互。**

## 目录

| 文件 | 作用 |
|---|---|
| `HotdogTweak/` | 注入 dylib 完整源码 + Xcode 工程（`HotdogTweak.m` 悬浮按钮，`HotdogShim.m` 利用核心） |
| `patch_ipa.py` | 跨平台 Python：Mach-O 注入 `LC_LOAD_DYLIB` + 放入 dylib + 重打包 IPA |
| `build_and_patch.sh` | macOS 一键：编译 dylib → 打补丁 → 出 IPA |
| `Hotd0gShim.m` | 官方 PoC 参考原件 |
| `analyze.py` / `verify_macho.py` | Mach-O 结构分析/验证工具 |

## 已验证的部分

主二进制 `FileHound`（thin arm64，iOS 17+，SwiftUI）分析结果：

- 加载命令区结束于 `0x1a88`，第一个数据段 `__TEXT` 之后 1.17 MB 填充空间 → 注入 `LC_LOAD_DYLIB` 无需移动任何段
- `patch_ipa.py` 已在你的 IPA 上实测：`ncmds 56→57`、`sizeofcmds 6760→6832`、新命令正确指向 `@executable_path/Frameworks/HotdogTweak.dylib`，重打包结构校验通过

## 唯一需要 Mac 的一步

iOS arm64 dylib 只能在 macOS 上用 Xcode 编译（Windows 没有 iPhoneOS 工具链）。在 Mac 上执行：

```bash
# 把整个 filehound 目录拷到 Mac（或直接在 Mac 上 git clone 后放进去）
./build_and_patch.sh FileHound-1.2.ipa
# 产出 FileHound-hotd0g.ipa
```

如果 FileHound-1.2.ipa 不在脚本旁，传路径：`./build_and_patch.sh /path/FileHound-1.2.ipa`。

## 安装（iPhone）

| 方式 | 步骤 |
|---|---|
| **TrollStore（推荐）** | 把 `FileHound-hotd0g.ipa` 拖进 TrollStore → 自动签名安装，无 7 天限制 |
| Sideloadly / AltStore | Apple ID 签名安装（免费账号 7 天重签） |
| 越狱设备 | `ldid -S Payload/FileHound.app/Frameworks/HotdogTweak.dylib` 后重签主程序安装 |

原 IPA 的 `_CodeSignature` 与 `embedded.mobileprovision` 在打补丁时会被移除，**签名由安装端完成**（TrollStore/Sideloadly 都会重签，包括嵌套 dylib）。

## 签名失败排查（"Signing failed / Check the IPA, P12 password…"）

先分清问题在哪一侧，用自检工具：

```bash
python3 check_ipa.py 你的.ipa
```

| check_ipa 结果 | 结论 | 处理 |
|---|---|---|
| `未注入 LC_LOAD_DYLIB` / `dylib 缺失` | 这是**原版** IPA，还没打补丁 | 先按上文在 Mac 上跑 `build_and_patch.sh` |
| `HotdogTweak.dylib 不是 Mach-O（占位文件）` | 打包时放错文件 | 用 Mac 编译出的真 dylib 重新跑 `patch_ipa.py` |
| `✅ IPA 结构完好` | IPA 没问题，**问题在证书侧** | 按下表查 |

证书侧排查（按出现频率）：

| 现象/可能原因 | 处理 |
|---|---|
| **原版能签、补丁包报错**（超级签/爱思等） | ① 先 `python3 check_ipa.py 补丁.ipa` 排除占位 dylib；② 旧版 `patch_ipa.py` 会删 `embedded.mobileprovision`，超级签要从它读 entitlements → 用**新版** patch_ipa.py（默认保留）重新打补丁，或对旧补丁包执行 `python3 restore_metadata.py 原版.ipa 补丁.ipa --with-signature` 再签 |
| 免费 Apple ID：根本没有 P12/描述文件 | 免费账号不提供 P12。改走 **Sideloadly**（Apple ID 直签，自动改 bundle id、自动生成描述文件）或 **TrollStore**（完全不用证书） |
| 描述文件 bundle id 与 App 不匹配 | App 的 bundle id 是 `com.hbs.filehound.3V23HYY884`，你的描述文件必须覆盖它（或通配符）。两条路：① 换覆盖该 id 的描述文件；② `python3 patch_ipa.py 原版.ipa dylib 输出.ipa --bundle-id 你描述文件里的id` 再签 |
| P12 密码错误 | 重新输入密码（注意区分导出密码与证书密码） |
| 证书过期 / 已吊销 | 换有效证书；爱思助手签名页会显示到期时间 |
| 描述文件过期 | 重新生成描述文件 |
| 设备 UDID 不在描述文件里（个人/公司开发者证书） | 把设备 UDID 加进开发者后台再生成描述文件 |

推荐顺序：**TrollStore > Sideloadly > P12 工具**。前两者不需要你手里这套 P12/描述文件组合。

## 使用

1. 打开 FileHound，等 1~2 秒，顶部出现红色按钮（App 启动时会后台预热连接 + 扫 inode 表）
2. 点按钮 → 状态文字走流程 → `✅ 已删除 /var/mobile/Library/Accounts`
3. 日志用 Xcode Console 或 Console.app 过滤 `[hotdog]` 查看

## 前提与备注

- 设备运行**未修复的 iOS 15.0–27.3 (RC)**（hotd0g 是 0day，修复后 `resolveBookmarkData` 会被加访问检查）
- carrier 书签依赖设备上存在 iCloud Drive 文件夹（`com~apple~CloudDocs`）；若失败会在按钮下方提示先开一次 iCloud Drive
- 删除后 `accountsd` 需要时可能重建该目录，属系统行为
- 原 PoC 为 GPLv3（Simon Münch / lostfnm），本工程为其衍生作品，同样按 GPLv3 发布
- 在非自有设备上运行需自行确认授权边界
