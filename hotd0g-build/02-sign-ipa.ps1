# ============================================================
# hotd0g Windows 签名脚本（用你的企业 p12 证书 + 描述文件）
# 前置: 下载 zsign.exe  https://github.com/zhlynn/zsign/releases
# 用法: 改下面 4 个变量后，在 PowerShell 里执行本脚本
# ============================================================

$Zsign   = "C:\tools\zsign.exe"                          # zsign.exe 的路径
$P12     = "C:\tools\你的证书.p12"                        # p12 证书
$P12Pass = "证书密码"                                     # p12 密码
$Mp      = "C:\tools\你的.mobileprovision"                # 描述文件

$InIpa  = Join-Path $PSScriptRoot "output\hotd0g-unsigned.ipa"
$OutIpa = Join-Path $PSScriptRoot "output\hotd0g-signed.ipa"

if (-not (Test-Path $InIpa))  { Write-Error "找不到 $InIpa，请先跑 01-build-unsigned-ipa.sh"; exit 1 }
if (-not (Test-Path $Zsign))  { Write-Error "找不到 zsign.exe"; exit 1 }
if (-not (Test-Path $P12))    { Write-Error "找不到 p12 证书"; exit 1 }
if (-not (Test-Path $Mp))     { Write-Error "找不到 mobileprovision"; exit 1 }

# -z 9 = zip 压缩等级；不加 -b 则沿用包内 Bundle ID (com.example.hotd0g)
& $Zsign -k $P12 -p $P12Pass -m $Mp -z 9 -o $OutIpa $InIpa

if ($LASTEXITCODE -eq 0 -and (Test-Path $OutIpa)) {
    Write-Host "OK -> $OutIpa"
    Write-Host "安装: 爱思助手 -> 应用游戏 -> 导入安装 -> 手机 设置>通用>VPN与设备管理 信任证书"
} else {
    Write-Host "签名失败 exit=$LASTEXITCODE"
}
