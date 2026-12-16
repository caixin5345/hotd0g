#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
restore_metadata.py — 把原版 IPA 里的 embedded.mobileprovision（可选 _CodeSignature）
原样还原到补丁版 IPA 里，再重新打包。

超级签/爱思等企业签管线常从 embedded.mobileprovision 读取 entitlements；
补丁时删掉它会导致"原包能签、补丁包报错"。

用法:
    python3 restore_metadata.py <原版.ipa> <补丁版.ipa> [输出.ipa]
    可选 --with-signature  同时还原 _CodeSignature（结构上尽量贴近原包）

注意: 还原的 _CodeSignature 是失效的旧签名（文件已改动），仅供对包结构敏感的
签名工具使用；真正签名仍由签名服务完成。
"""

import argparse
import os
import shutil
import sys
import zipfile


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("original_ipa")
    ap.add_argument("patched_ipa")
    ap.add_argument("output_ipa", nargs="?", default=None)
    ap.add_argument("--with-signature", action="store_true")
    args = ap.parse_args()

    orig = os.path.abspath(args.original_ipa)
    patched = os.path.abspath(args.patched_ipa)
    out = args.output_ipa or os.path.splitext(patched)[0] + "-restored.ipa"
    out = os.path.abspath(out)

    with zipfile.ZipFile(orig) as zo, zipfile.ZipFile(patched) as zp:
        onames = zo.namelist()
        pnames = zp.namelist()

        app = sorted({n.split("/")[1] for n in pnames
                      if n.startswith("Payload/") and ".app/" in n})
        if len(app) != 1:
            sys.exit(f"补丁包里应有恰好一个 .app: {app}")
        app = app[0]

        restore = {}
        prov = f"Payload/{app}/embedded.mobileprovision"
        if prov in onames:
            restore[prov] = zo.read(prov)
            print(f"+ embedded.mobileprovision ({len(restore[prov])} B)")
        else:
            print("! 原版包里没有 embedded.mobileprovision")

        sig_entries = [n for n in onames if n.startswith(f"Payload/{app}/_CodeSignature/")]
        if args.with_signature and sig_entries:
            for n in sig_entries:
                restore[n] = zo.read(n)
            print(f"+ _CodeSignature ({len(sig_entries)} 个文件，签名已失效仅作结构占位)")
        elif sig_entries:
            print("  （--with-signature 可一并还原 _CodeSignature 结构占位）")

        if not restore:
            sys.exit("原版包里没有可还原的内容")

        work = os.path.join(os.path.dirname(out), ".restore_work")
        if os.path.isdir(work):
            shutil.rmtree(work)
        os.makedirs(work)
        for n in pnames:
            if n.endswith("/"):
                continue
            data = zp.read(n)
            dst = os.path.join(work, n.replace("/", os.sep))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, "wb") as f:
                f.write(data)

        for n, data in restore.items():
            if n.endswith("/"):
                continue
            dst = os.path.join(work, n.replace("/", os.sep))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            with open(dst, "wb") as f:
                f.write(data)

    if os.path.exists(out):
        os.remove(out)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _, files in os.walk(work):
            for name in files:
                full = os.path.join(root, name)
                rel = os.path.relpath(full, work).replace(os.sep, "/")
                zf.write(full, rel)
    shutil.rmtree(work, ignore_errors=True)
    print(f"✅ {out}")


if __name__ == "__main__":
    main()
