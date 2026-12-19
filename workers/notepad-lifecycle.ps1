param([Parameter(Mandatory)][string]$ReceiptPath)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows' -or -not $env:RUNNER_TEMP) {
    throw 'This worker is intended only for disposable GitHub-hosted Windows jobs. Refusing to run here.'
}
# Fixed, reviewed fixture. An untrusted manifest cannot supply a command or URL.
$releases = @{
    old = @{
        Url='https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.9.9/npp.8.9.9.Installer.x64.exe'
        InstallerHash='a18cfb33d616c8eecda0059604d40bdb9d607fbc4ede857c8be6e41986464367'
        ExecutableHash='b1bb271b558f6e33f357276fa530363c18494a4e9d3be973e3ccd8cb626b867d'
        ProductVersion='8.9.9.0'
    }
    candidate = @{
        Url='https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.9.9.1/npp.8.9.9.1.Installer.x64.exe'
        InstallerHash='ce3267f5c4e7e42f847e00f4b20234da6150647203033cdde34a69593efc3152'
        ExecutableHash='5518ad65f576b993c48da1878bda83a62f7a101d246aefab472379ca8800390c'
        ProductVersion='8.9.9.1'
    }
}
$root = Join-Path $env:RUNNER_TEMP ('release-replay-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $root
$target = Join-Path $root 'installed'
$app = Join-Path $target 'notepad++.exe'
$uninstaller = Join-Path $target 'uninstall.exe'
$steps = [System.Collections.Generic.List[object]]::new()
$phases = @('install','launch','upgrade','uninstall')

function Download-Verified($release, [string]$name) {
    $file=Join-Path $root $name
    Invoke-WebRequest -Uri $release.Url -OutFile $file
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $release.InstallerHash) {
        throw "Pinned installer digest did not match for $name."
    }
    $signature=Get-AuthenticodeSignature -LiteralPath $file
    if ($signature.Status -ne 'Valid' -or
        $signature.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false) -ne 'NOTEPAD++') {
        throw "Installer signature or publisher did not match for $name."
    }
    return $file
}

function Invoke-Installer([string]$file, [string]$arguments) {
    $process=Start-Process -FilePath $file -ArgumentList $arguments -WindowStyle Hidden -PassThru
    if (-not $process.WaitForExit(120000)) {
        Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue
        throw 'Installer/uninstaller exceeded the time limit.'
    }
    if ($process.ExitCode -ne 0) {throw "Installer/uninstaller exited $($process.ExitCode)."}
}

function Assert-Installed($release) {
    if (-not (Test-Path -LiteralPath $app -PathType Leaf)) {throw 'App missing at the expected install path.'}
    if ((Get-Item -LiteralPath $app).VersionInfo.ProductVersion -ne $release.ProductVersion) {
        throw "Installed executable did not report version $($release.ProductVersion)."
    }
    if ((Get-FileHash -LiteralPath $app -Algorithm SHA256).Hash -ne $release.ExecutableHash) {
        throw 'Installed executable differs from the pinned package member.'
    }
}

function Assert-Starts {
    $process=Start-Process -FilePath $app -ArgumentList '-multiInst -nosession -noPlugin' -WindowStyle Hidden -PassThru
    try {
        if ($process.WaitForExit(3000)) {throw "App exited within three seconds (code $($process.ExitCode))."}
        $process.Refresh()
        if ($process.Path -ne $app) {throw 'Unexpected process path.'}
    } finally {
        if (-not $process.HasExited) {Stop-Process -Id $process.Id -Force; $null=$process.WaitForExit(5000)}
    }
}

try {
    if (Test-Path -LiteralPath $target) {throw 'Target must not already exist.'}
    $old=Download-Verified $releases.old 'previous.exe'
    $candidate=Download-Verified $releases.candidate 'candidate.exe'
    Invoke-Installer $old ('/S /D=' + $target)
    Assert-Installed $releases.old
    $steps.Add(@{phase='install';status='pass';detail='Previous signed installer exited 0; installed executable version and digest matched.'})
    Assert-Starts
    $steps.Add(@{phase='launch';status='pass';detail='Previous executable started from the install path and survived three seconds. No window interaction verified.'})
    Invoke-Installer $candidate ('/S /D=' + $target)
    Assert-Installed $releases.candidate
    Assert-Starts
    $steps.Add(@{phase='upgrade';status='pass';detail='Candidate installer exited 0, replaced the executable with the expected digest/version and started it.'})
    if (-not (Test-Path -LiteralPath $uninstaller -PathType Leaf)) {throw 'Uninstaller did not exist at the expected install path.'}
    Invoke-Installer $uninstaller '/S'
    $deadline=(Get-Date).AddSeconds(15)
    while ((Test-Path -LiteralPath $app) -and (Get-Date) -lt $deadline) {Start-Sleep -Milliseconds 300}
    if (Test-Path -LiteralPath $app) {throw 'App executable remained after uninstall.'}
    $steps.Add(@{phase='uninstall';status='pass';detail='Uninstaller exited 0 and removed the expected app executable. Profile directories were not checked.'})
} catch {
    $detail=$_.Exception.Message -replace '[\r\n]+',' '
    $steps.Add(@{phase=$phases[$steps.Count];status='fail';detail=$detail.Substring(0,[Math]::Min(400,$detail.Length))})
}
while ($steps.Count -lt $phases.Count) {
    $steps.Add(@{phase=$phases[$steps.Count];status='not-run';detail='A previous stage failed.'})
}
$receipt=[ordered]@{
    schema=1;kind='lifecycle';project='notepad-plus-plus';version='8.9.9.1'
    sha256=$releases.candidate.InstallerHash
    run_id=("$env:GITHUB_RUN_ID-$env:GITHUB_RUN_ATTEMPT")
    environment='github-hosted/windows'
    captured_at=[DateTimeOffset]::UtcNow.ToString('o')
    steps=@($steps.ToArray())
}
# Write even on an executable failure; do not turn a failed run into success.
$receipt | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $ReceiptPath -Encoding utf8NoBOM
$steps | Format-Table -Property phase,status,detail
if ($steps.status -contains 'fail') {exit 1}
