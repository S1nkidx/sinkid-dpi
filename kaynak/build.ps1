# Sinkid DPI'ı derler: bir üst klasördeki Sinkid DPI.exe
#   .\build.ps1          yayın derlemesi
#   .\build.ps1 -Test    önce testleri çalıştırır
#   .\build.ps1 -Repo sahip/depo   yeni sürüm denetimini bu GitHub deposuna bağlar
#   .\build.ps1 -Feedback https://...   geri bildirim aracısının adresi (tools\geri-bildirim)
#   .\build.ps1 -Sign    GitHub'a yüklenecek dosyayı ve güncelleme imzasını yayin klasörüne koyar (tools\imza.ps1)
param([switch]$Test, [string]$Repo, [string]$Feedback, [switch]$Sign)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) { $env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH" }
# Derleme ara dosyaları büyük; OneDrive gibi eşitlenen klasörlerin dışında tut.
if (-not $env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR = Join-Path ([IO.Path]::GetTempPath()) 'sinkid-target' }

function Invoke-Cargo([string[]]$Arguments) {
    & cargo @Arguments
    if ($LASTEXITCODE) { throw "cargo $Arguments basarisiz" }
}

if ($Repo) {
    if ($Repo -notmatch '^[\w.-]+/[\w.-]+$') { throw 'Repo sahip/depo biciminde olmali' }
    $env:SINKID_REPO = $Repo
}
if ($Feedback) {
    if ($Feedback -match 'discord(app)?\.com') { throw 'Webhook adresi programa yazilamaz: exe dosyasindan okunabilir. tools\geri-bildirim klasorune bak.' }
    if ($Feedback -notmatch '^https://[A-Za-z0-9.-]+(/[A-Za-z0-9/._-]*)?$') { throw 'Feedback https://... biciminde olmali' }
    $env:SINKID_FEEDBACK = $Feedback
}
# Gizli ya da kişisel bilgi yanlışlıkla koda girmişse derleme.
$secret = 'api/webhooks/\d+|[\/]Users[\/]' + [regex]::Escape($env:USERNAME) + '\b'
$leak = Get-ChildItem (Split-Path $root) -Recurse -File -Include *.rs, *.slint, *.txt, *.md, *.js, *.toml, *.ps1 |
    Where-Object { $_.FullName -notmatch '\\target\\' } | Select-String -Pattern $secret | Select-Object -First 5
if ($leak) { throw "Kodda webhook adresi ya da kullanici klasoru var: $($leak -join '; ')" }

Push-Location $root
try {
    if ((& rustc -vV) -match 'host: .*-gnu$') {
        # Rust'ın gnu sürümüyle gelen dlltool eksik bir araca ihtiyaç duyar; kendi küçük sürümümüzü kullan.
        $tool = "$env:CARGO_TARGET_DIR-dlltool"
        Invoke-Cargo 'build', '--release', '--quiet', '--manifest-path', 'tools/dlltool/Cargo.toml', '--target-dir', $tool
        $env:PATH = "$tool\release;$env:PATH"
    }
    if ($Test) { Invoke-Cargo 'test', '-p', 'sinkid-core' }
    # Derleyen kişinin klasör yolları (kullanıcı adı dahil) programın içine yazılmasın.
    $cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { "$env:USERPROFILE\.cargo" }
    $env:CARGO_ENCODED_RUSTFLAGS = @(
        "--remap-path-prefix=$env:USERPROFILE=~", "--remap-path-prefix=$cargoHome=cargo",
        "--remap-path-prefix=$env:CARGO_TARGET_DIR=target", "--remap-path-prefix=$root=sinkid-dpi") -join [char]0x1f
    try { Invoke-Cargo 'build', '--release', '-p', 'sinkid-dpi' }
    finally { Remove-Item Env:CARGO_ENCODED_RUSTFLAGS }
}
finally { Pop-Location }

$exe = Join-Path (Split-Path $root) 'Sinkid DPI.exe'
Copy-Item "$env:CARGO_TARGET_DIR\release\sinkid-dpi.exe" $exe -Force

# Simge ve uygulama bildirimi
Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public static class ExeResources
{
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr BeginUpdateResource(string file, bool delete);
    [DllImport("kernel32", SetLastError = true)]
    static extern bool UpdateResource(IntPtr h, IntPtr type, IntPtr name, ushort lang, byte[] data, int size);
    [DllImport("kernel32", SetLastError = true)]
    static extern bool EndUpdateResource(IntPtr h, bool discard);

    public static void Apply(string exe, string png, string manifest)
    {
        IntPtr h = BeginUpdateResource(exe, false);
        if (h == IntPtr.Zero) throw new Win32Exception();
        var group = new MemoryStream();
        var w = new BinaryWriter(group);
        int[] sizes = { 16, 24, 32, 48, 256 };
        w.Write((ushort)0); w.Write((ushort)1); w.Write((ushort)sizes.Length);
        using (var src = new Bitmap(png))
            for (int i = 0; i < sizes.Length; i++)
            {
                int n = sizes[i];
                var ms = new MemoryStream();
                using (var b = new Bitmap(n, n, PixelFormat.Format32bppArgb))
                {
                    using (Graphics g = Graphics.FromImage(b))
                    {
                        g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                        g.DrawImage(src, new Rectangle(0, 0, n, n));
                    }
                    b.Save(ms, ImageFormat.Png);
                }
                byte[] d = ms.ToArray();
                Set(h, 3, i + 1, d);
                w.Write((byte)(n % 256)); w.Write((byte)(n % 256)); w.Write((ushort)0);
                w.Write((ushort)1); w.Write((ushort)32); w.Write(d.Length); w.Write((ushort)(i + 1));
            }
        Set(h, 14, 1, group.ToArray());
        Set(h, 24, 1, Encoding.UTF8.GetBytes(manifest));
        if (!EndUpdateResource(h, false)) throw new Win32Exception();
    }

    static void Set(IntPtr h, int type, int name, byte[] d)
    {
        if (!UpdateResource(h, (IntPtr)type, (IntPtr)name, 1033, d, d.Length)) throw new Win32Exception();
    }
}
'@
$manifest = @'
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges>
    <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
  </requestedPrivileges></security></trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application>
    <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
  </application></compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3"><windowsSettings>
    <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
  </windowsSettings></application>
</assembly>
'@
$text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($exe))
if ($text.IndexOf("\$env:USERNAME\", [StringComparison]::OrdinalIgnoreCase) -ge 0) { throw 'Programin icinde kullanici klasorunun yolu kaldi.' }
if ($text.Contains('api/webhooks/')) { throw 'Programin icinde webhook adresi var.' }
[ExeResources]::Apply($exe, (Join-Path $root 'assets\simge.png'), $manifest)
'{0} ({1:N1} MB)' -f $exe, ((Get-Item $exe).Length / 1MB)
"SHA-256: $((Get-FileHash $exe).Hash)"
if ($Sign) {
    $version = [regex]::Match([IO.File]::ReadAllText((Join-Path $root 'Cargo.toml')), '(?m)^version = "([\d.]+)"').Groups[1].Value
    $out = Join-Path $root 'yayin'
    New-Item -ItemType Directory -Force $out | Out-Null
    $asset = Join-Path $out 'Sinkid.DPI.exe'
    Copy-Item $exe $asset -Force
    & (Join-Path $root 'tools\imza.ps1') -Dosya $asset -Surum $version
}
