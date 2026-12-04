# KUKA dylib 反编译重建工程

针对 `TG：iOSKUKA.dylib`（台球世界 6.92 内置的远程授权插件）的完整逆向工程。

## 内容

- `decompile_report.md` — 完整反编译报告：Mach-O 结构、8 个类、537 个方法、网络协议、补丁地址表
- `KUKA_decompiled.h` — 全部方法的 ObjC 头文件声明（带 IMP 地址注释）
- `KUKAReborn.m` — 反编译重建的 Objective-C 实现，可直接编译成你自己的 dylib
- `Makefile` — arm64 真机编译 + ad-hoc 签名
- `rebuild_via_patch.py` — 无 Xcode 时的字节级重建路径（keystone 汇编 + ad-hoc 重签）
- `objc_methods.json` / `decompile_meta.json` — 结构化元数据

## 逆向方法

1. Python 解析 Mach-O load commands / chained fixups
2. 手工还原 ObjC relative method list（IMP 基址 = 字段地址 + int32 偏移）
3. capstone arm64 反汇编核心授权函数
4. strings / __cfstring 还原网络端点与 JSON 协议

## 核心发现

该 dylib 通过 `config5.json` / `status5.json` / `verify5.php` 做远程授权，
含 `trialExpired`、`cacheTTL`（默认 86400s）、`deviceVerification`、`remoteTerminate`
等判定字段 —— 这就是"第一天能玩、第二天失效"的根因。

## Release

防封版 IPA（`billiards_6.92_antiban.ipa`）见 Releases 页面。

## 免责

本项目仅用于本地逆向学习与兼容性研究。
