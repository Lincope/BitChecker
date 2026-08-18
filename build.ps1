$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path $csc)) { $csc = 'C:\Windows\Microsoft.NET\Framework\v4.0.30319\csc.exe' }
& $csc /nologo /target:winexe /platform:anycpu /codepage:65001 /optimize+ `
  /out:"$root\BitChecker.exe" `
  /r:System.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll `
  /r:"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.IO.Compression.dll" `
  /r:"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.IO.Compression.FileSystem.dll" `
  "$root\Program.cs"
if ($LASTEXITCODE -ne 0) { throw '编译失败' }
Write-Host "OK: $root\BitChecker.exe"