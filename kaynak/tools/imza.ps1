# Güncelleme imzası. Programın kabul edeceği yeni sürümleri yalnızca bu anahtarın sahibi yayınlayabilir.
#   .\imza.ps1 -Yeni                       anahtar oluşturur (bir kez)
#   .\imza.ps1 -Dosya x.exe -Surum 1.2.3   x.exe.imza dosyasını yazar
#   .\imza.ps1 -Yedekle D:\yedek.txt       parolayla şifreli yedek alır
#   .\imza.ps1 -GeriYukle D:\yedek.txt     yedekten geri yükler
# Anahtar kullanıcı klasöründe, yalnızca bu Windows hesabının açabileceği biçimde şifreli durur. Depoya girmez.
param([switch]$Yeni, [string]$Dosya, [string]$Surum, [string]$Yedekle, [string]$GeriYukle,
    [string]$Klasor = (Join-Path $env:USERPROFILE '.sinkid-imza'), [string]$AcikAnahtar = (Join-Path $PSScriptRoot '..\core\guncelleme-anahtari.txt'))
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security, System.Core
$store = Join-Path $Klasor 'anahtar.dat'
$pkcs8 = [Security.Cryptography.CngKeyBlobFormat]::Pkcs8PrivateBlob
function ConvertTo-Hex([byte[]]$b) { ([BitConverter]::ToString($b) -replace '-').ToLower() }
function Save-Key([byte[]]$blob) {
    if (Test-Path $store) { throw "Anahtar zaten var: $store" }
    New-Item -ItemType Directory -Force $Klasor | Out-Null
    [IO.File]::WriteAllBytes($store, [Security.Cryptography.ProtectedData]::Protect($blob, $null, 'CurrentUser'))
    $key = [Security.Cryptography.CngKey]::Import($blob, $pkcs8)
    $public = $key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    [IO.File]::WriteAllText($AcikAnahtar, (ConvertTo-Hex $public[8..71]))
}
function Read-Key { [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($store), $null, 'CurrentUser') }
function Get-Secret([byte[]]$salt) {
    $s = Read-Host 'Yedek parolasi' -AsSecureString
    $p = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($s)
    try { $text = [Runtime.InteropServices.Marshal]::PtrToStringUni($p) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($p) }
    if ($text.Length -lt 10) { throw 'Parola en az 10 karakter olmali' }
    (New-Object Security.Cryptography.Rfc2898DeriveBytes $text, $salt, 600000, ([Security.Cryptography.HashAlgorithmName]::SHA256)).GetBytes(64)
}
if ($Yeni) {
    $p = New-Object Security.Cryptography.CngKeyCreationParameters
    $p.ExportPolicy = 'AllowPlaintextExport'
    $key = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, [NullString]::Value, $p)
    Save-Key $key.Export($pkcs8)
    "Anahtar olusturuldu: $store"
}
if ($Dosya) {
    if ($Surum -notmatch '^\d+\.\d+\.\d+$') { throw 'Surum 1.2.3 biciminde olmali' }
    $sha = [Security.Cryptography.SHA256]::Create()
    [byte[]]$text = [Text.Encoding]::ASCII.GetBytes("sinkid-dpi-guncelleme`n$Surum`n") + $sha.ComputeHash([IO.File]::ReadAllBytes((Resolve-Path $Dosya)))
    $ec = New-Object Security.Cryptography.ECDsaCng ([Security.Cryptography.CngKey]::Import((Read-Key), $pkcs8))
    [IO.File]::WriteAllText("$((Resolve-Path $Dosya).Path).imza", (ConvertTo-Hex $ec.SignHash($sha.ComputeHash($text))))
    "Imzalandi: $Dosya ($Surum)"
}
if ($Yedekle) {
    $salt = New-Object byte[] 16; $iv = New-Object byte[] 16
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($salt); $rng.GetBytes($iv)
    $k = Get-Secret $salt
    $aes = [Security.Cryptography.Aes]::Create(); $aes.Key = $k[0..31]; $aes.IV = $iv
    $blob = Read-Key
    [byte[]]$body = $salt + $iv + $aes.CreateEncryptor().TransformFinalBlock($blob, 0, $blob.Length)
    $mac = (New-Object Security.Cryptography.HMACSHA256 (, [byte[]]$k[32..63])).ComputeHash($body)
    [IO.File]::WriteAllText($Yedekle, [Convert]::ToBase64String($body + $mac))
    "Yedek yazildi: $Yedekle. Parolayi unutursan yedek acilamaz."
}
if ($GeriYukle) {
    [byte[]]$all = [Convert]::FromBase64String([IO.File]::ReadAllText($GeriYukle))
    [byte[]]$body = $all[0..($all.Length - 33)]
    $k = Get-Secret $body[0..15]
    $mac = (New-Object Security.Cryptography.HMACSHA256 (, [byte[]]$k[32..63])).ComputeHash($body)
    if ((ConvertTo-Hex $mac) -ne (ConvertTo-Hex $all[($all.Length - 32)..($all.Length - 1)])) { throw 'Parola yanlis ya da yedek bozuk' }
    $aes = [Security.Cryptography.Aes]::Create(); $aes.Key = $k[0..31]; $aes.IV = $body[16..31]
    Save-Key $aes.CreateDecryptor().TransformFinalBlock($body, 32, $body.Length - 32)
    "Anahtar geri yuklendi: $store"
}
