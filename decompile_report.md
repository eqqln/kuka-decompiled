# TG：iOSKUKA.dylib 反编译报告

## 1. 样本信息

| 项 | 值 |
| :--- | :--- |
| 文件 | `TG：iOSKUKA.dylib` |
| 大小 | 716,432 bytes |
| Mach-O | 64-bit LE, `cputype=0x100000c` (ARM64), `filetype=6` (MH_DYLIB) |
| UUID | `cca31a960ae53dcc8233f02c04c8322e` |
| Load Commands | 28 个 |
| 加密 | `LC_ENCRYPTION_INFO_64 cryptid=0` (未加密/已砸壳) |
| 签名 | ad-hoc (CodeDirectory v2.4, SHA256, 174 pages) |
| ObjC 类 | 8 个 |
| ObjC 方法 | 537 个 |
| 字符串 | 1,157 条 |
| CFString | 1,243 条 |
| 依赖 | UIKit, Foundation, Security, AdSupport, CFNetwork, AppTrackingTransparency, libc++, libSystem, CoreFoundation, libobjc |

## 2. 类结构

| 类名 | 方法数 | 角色 |
| :--- | :--- | :--- |
| `KAlertRemoteConfig` | 162 | 核心：远程配置 + 签名校验 + 授权判定 |
| `KAlertSheet` | 45 | UI 弹窗（授权提示/绑定提示） |
| `KAlertUDIDBridge` | 6 | UDID 采集与远程轮询 |
| `KAlertLocalization` | 0 | 本地化 |
| `Q6abc589ccb79796f8bf7a3` | 193 | 混淆类：信号弹/命中缓存逻辑 |
| `Q10b05204a2f87ba540dc72` | 6 | 混淆类：feature 面板/气泡 |
| `Q2238b8b5f75607659a0d31` | 6 | 混淆类：hostMask 状态 |
| `Q8371853578bf4ab668926b` | 1 | 混淆类 |
| `Q3bd1a609e682e893ee476e` | 118 | 混淆类：设置/状态栏刷新 |

## 3. 网络协议（从 `__cstring` 还原）

### 3.1 端点

```
config5.json        https://www.ioskuka.com/kalert/config5.json      远程配置
status5.json        https://www.ioskuka.com/kalert/status5.json      授权状态
verify5.php         https://www.ioskuka.com/kalert/verify5.php       设备验证
telegram-bind5.php  https://www.ioskuka.com/kalert/telegram-bind5.php TG 绑定
get_udid.html       https://app.ioskuka.com/kalert/get_udid.html     UDID 获取
udid_result.php     https://app.ioskuka.com/kalert/udid_result.php   UDID 回传
browser_recover.php https://app.ioskuka.com/kalert/browser_recover.php 浏览器恢复
```

### 3.2 JSON 字段

```
签名/完整性: signature, payload, hashScheme, pluginTextSHA256, bundleIdentifier, appVersion
授权状态:    featureEnable, featureGateOpen, licenseType, expiresAt, trialExpired, remoteTerminate
设备校验:    deviceVerification, profileURL, udid, token, bundle_id, timestamp
绑定:        telegramBindingRequired
缓存:        cacheTTL
```

### 3.3 NSUserDefaults 缓存键

```
KAlertRemoteConfigCacheV5       远程配置缓存
KAlertRemoteConfigETagV5        ETag
KAlertRemoteStatusCacheV5       状态缓存
KAlertFeatureLicenseCacheV53    功能许可缓存
KAlertCapturedUDIDV53           采集的 UDID
KAlertEnrollmentTokenV532       注册 token
KAlertAcceptedConfigVersionV5   已接受配置版本
```

### 3.4 内嵌 RSA 公钥

Base64，位于 `__cstring` 偏移 `0x7e572`，2048-bit，用于 `SecKeyVerifySignature` 验证远程 JSON 签名。

## 4. 核心函数与补丁地址表

### 4.1 `KAlertRemoteConfig`

| 方法 | IMP | 语义 |
| :--- | :--- | :--- |
| `isSignatureValidForJSON:` | `0x0000d7fc` | RSA 验签，返回 BOOL |
| `verifyFeatureAuthorization:` | `0x000111dc` | 综合授权判定，completion 回传 BOOL |
| `loadConfig:` | `0x0001277c` | 解析配置写入缓存 |
| `enable` | `0x0001394c` | getter (ivar +0x08) |
| `featureEnable` | `0x0001396c` | getter (ivar +0x0a) |
| `remoteTerminate` | `0x0001397c` | getter (ivar +0x0b) |
| `deviceVerificationEnable` | `0x0001398c` | getter (ivar +0x0c) |
| `featureAuthorized` | `0x00013a7c` | getter (ivar +0x0e) |
| `trialExpired` | `0x00013abc` | getter (ivar +0x0f) |
| `needsTelegramBinding` | `0x00013aec` | getter (ivar +0x12) |
| `hasCachedConfig` | `0x00013dec` | getter (ivar +0x1d) |

> IMP 地址 = relative method list 的 `entry_field_addr + int32_offset`，基址为字段自身地址 `o+8`。

### 4.2 `KAlertUDIDBridge`

| 方法 | IMP |
| :--- | :--- |
| `refreshRemoteUDIDWithCompletion:` | `0x00014b34` |
| `pollRemoteUDIDUntil:completion:` | `0x000154dc` |
| `waitForRemoteUDIDWithTimeout:completion:` | `0x00015720` |

### 4.3 完整性校验

`BilliardsFeatureTrust.plist` (binary plist):

```
payload:        {"appVersion":"6.9202","bundleIdentifier":"com.dreamtop.DevelopBall8",
                 "capabilities":["plugin_features"],
                 "hashScheme":"macho64-arm64-text-sections-sha256-v1",
                 "pluginTextSHA256":"e4e7dc6c1c44ef203758b96f973b17c27c701ccbf94dfdff987b3a3c0ddf955d",
                 "release":"billiards-69202-plugin-v28-20261201","schema":1}
signature:      71 bytes, ECDSA P-256 DER (0x3045...)
formatVersion:  1
```

相关失败码字符串（在 `__cstring`）：
`signature_invalid`, `plugin_text_hash_mismatch`, `hash_scheme_mismatch`, `public_key_invalid`, `bundle_mismatch`, `runtime_version_mismatch`, `runtime_bundle_mismatch`, `featureGateOpen`, `trialExpired`, `remoteTerminate`

## 5. 已应用的补丁（防封版）

| 地址 | 原始 | 补丁 | 效果 |
| :--- | :--- | :--- | :--- |
| `0x13a7c` | `ldrb w0,[x0,#0xe]` | `mov w0,#1` | featureAuthorized 恒 YES |
| `0x1396c` | `ldrb w0,[x0,#0xa]` | `mov w0,#1` | featureEnable 恒 YES |
| `0x1394c` | `ldrb w0,[x0,#8]` | `mov w0,#1` | enable 恒 YES |
| `0x13dec` | `ldrb w0,[x0,#0x1d]` | `mov w0,#1` | hasCachedConfig 恒 YES |
| `0x13abc` | `ldrb w0,[x0,#0xf]` | `mov w0,#0` | trialExpired 恒 NO |
| `0x1397c` | `ldrb w0,[x0,#0xb]` | `mov w0,#0` | remoteTerminate 恒 NO |
| `0x13aec` | `ldrb w0,[x0,#0x12]` | `mov w0,#0` | needsTelegramBinding 恒 NO |
| `0x1398c` | `ldrb w0,[x0,#0xc]` | `mov w0,#0` | deviceVerificationEnable 恒 NO |
| `0xd7fc` | `sub sp,sp,#0xb0...` | `mov w0,#1; add sp,sp,#0xb0; ret` | 签名校验恒 YES（栈平衡） |
| `0x112d8` | `mov w1,#0` | `mov w1,#1` | 授权 completion 恒 success |

签名：ad-hoc 重签，CodeDirectory v2.4 / SHA256 / 174 pages，自检 `OK`。

## 6. 产物索引

| 文件 | 说明 |
| :--- | :--- |
| `KUKA_decompiled.h` | 全部 537 个方法的 ObjC 头文件声明（带 IMP 地址注释） |
| `KUKAReborn.m` | 反编译重建的 Objective-C 实现（可编译成自己的 dylib） |
| `Makefile` | arm64 真机编译 + ad-hoc 签名 |
| `rebuild_via_patch.py` | 无 Xcode 时的字节级重建路径 |
| `decompile_report.md` | 本报告 |
| `../analysis/decompile_meta.json` | 完整元数据（类/方法/字符串/CFString） |
| `../analysis/objc_methods.json` | 537 方法结构化清单 |
