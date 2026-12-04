#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
无需 Xcode 的重建路径: 直接从已反编译的 arm64 补丁点重建 dylib。
当没有 clang/SDK 时, 用本脚本对原始 dylib 做字节级重建 + ad-hoc 重签,
等价于"把你自己的 dylib"做出来 (基于反编译得到的精确地址表)。

用法: python3 rebuild_via_patch.py <原始kuka.dylib> <输出dylib>
"""
import sys, os, struct
from keystone import *

KS = Ks(KS_ARCH_ARM64, KS_MODE_LITTLE_ENDIAN)
def asm(s): return bytes(KS.asm(s)[0])

# 反编译得到的精确补丁地址表（见 decompile_report.md）
PATCH_TABLE = [
    # (地址, 原始语义, 新指令, 说明)
    (0x13a7c, 'ldrb w0,[x0,#0xe]', 'mov w0, #1', 'featureAuthorized getter -> YES'),
    (0x1396c, 'ldrb w0,[x0,#0xa]', 'mov w0, #1', 'featureEnable getter -> YES'),
    (0x1394c, 'ldrb w0,[x0,#8]',   'mov w0, #1', 'enable getter -> YES'),
    (0x13dec, 'ldrb w0,[x0,#0x1d]','mov w0, #1', 'hasCachedConfig getter -> YES'),
    (0x13abc, 'ldrb w0,[x0,#0xf]', 'mov w0, #0', 'trialExpired getter -> NO'),
    (0x1397c, 'ldrb w0,[x0,#0xb]', 'mov w0, #0', 'remoteTerminate getter -> NO'),
    (0x13aec, 'ldrb w0,[x0,#0x12]','mov w0, #0', 'needsTelegramBinding getter -> NO'),
    (0x1398c, 'ldrb w0,[x0,#0xc]', 'mov w0, #0', 'deviceVerificationEnable getter -> NO'),
    (0x112d8, 'mov w1,#0',         'mov w1, #1', 'auth completion -> success'),
]

def rebuild(src, dst):
    data = bytearray(open(src,'rb').read())
    applied = []
    for addr, orig, newins, desc in PATCH_TABLE:
        nb = asm(newins)
        old = bytes(data[addr:addr+len(nb)])
        data[addr:addr+len(nb)] = nb
        applied.append((addr, old.hex(), nb.hex(), desc))
    open(dst,'wb').write(data)
    # ad-hoc 重签
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','analysis'))
    try:
        import adhoc_sign
        final = dst.replace('.dylib','.signed.dylib')
        adhoc_sign.sign(dst, final)
        ok, msg = adhoc_sign.verify(final)
        print('ad-hoc re-sign:', 'OK' if ok else 'FAIL', msg)
    except Exception as e:
        print('re-sign skipped:', e)
    return applied

if __name__ == '__main__':
    if len(sys.argv) < 3:
        print(__doc__); sys.exit(1)
    for a,o,n,d in rebuild(sys.argv[1], sys.argv[2]):
        print(f'  0x{a:06x} {o} -> {n}  {d}')
