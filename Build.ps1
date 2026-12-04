# Builds InterruptWarden.exe from InterruptWarden.ps1 using tools that ship with Windows.
# Optional: put an app.ico in this folder to use it as the program icon.
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot

$csc = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $csc)) { throw "C# compiler not found: $csc" }

$opts = @(
    '/nologo', '/target:winexe', '/optimize', '/platform:anycpu',
    "/out:$here\InterruptWarden.exe",
    "/win32manifest:$here\app.manifest",
    "/resource:$here\InterruptWarden.ps1,InterruptWarden.ps1",
    "/reference:$([PSObject].Assembly.Location)",
    '/reference:System.Windows.Forms.dll'
)
if (Test-Path -LiteralPath "$here\app.ico") { $opts += "/win32icon:$here\app.ico" }

& $csc $opts "$here\Launcher.cs"
if ($LASTEXITCODE -ne 0) { throw 'Build failed - see the errors above. Close Interrupt Warden if it is running.' }
Write-Host "Built $here\InterruptWarden.exe"
