<#
.SYNOPSIS
    Verifies a built fastsh.exe binary (and optional SHA256SUMS.txt / git tag).
    Compatible with both Windows PowerShell 5.1 and PowerShell 7+.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ExePath,

    [string]$ExpectedVersion = '',

    [string]$ShaSumsPath = '',

    [string]$CheckTag = '',

    [string]$ExpectedArch = '',

    [int]$TimeoutMs = 15000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-CargoPackageVersion {
    param([string]$CargoTomlPath)
    $text = [System.IO.File]::ReadAllText($CargoTomlPath, [System.Text.Encoding]::UTF8)
    $inPackage = $false
    foreach ($rawLine in ($text -split "\r?\n")) {
        $line = $rawLine.Trim()
        if ($line -match '^\[([^\]]+)\]') {
            $inPackage = ($Matches[1].Trim() -eq 'package')
            continue
        }
        if ($inPackage -and $line -match '^version\s*=\s*"([^"]+)"') {
            return $Matches[1]
        }
    }
    throw "Failed to parse [package] version from $CargoTomlPath"
}

function Find-RepoCargoToml {
    $candidates = @(
        (Join-Path (Get-Location).Path 'Cargo.toml'),
        (Join-Path (Split-Path -Parent $PSScriptRoot) 'Cargo.toml')
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $c).Path
        }
    }
    return $null
}

function Read-AsciiZ {
    param(
        [byte[]]$Bytes,
        [int]$Offset
    )
    $sb = New-Object System.Text.StringBuilder
    for ($i = $Offset; $i -lt $Bytes.Length; $i++) {
        $b = $Bytes[$i]
        if ($b -eq 0) { break }
        [void]$sb.Append([char]$b)
    }
    return $sb.ToString()
}

function Convert-RvaToFileOffset {
    param(
        [uint32]$Rva,
        [object[]]$Sections,
        [int]$FileLength
    )
    foreach ($sec in $Sections) {
        $span = [Math]::Max([uint32]$sec.VirtualSize, [uint32]$sec.SizeOfRawData)
        if ($Rva -ge $sec.VirtualAddress -and $Rva -lt ($sec.VirtualAddress + $span)) {
            $delta = $Rva - $sec.VirtualAddress
            if ($delta -ge $sec.SizeOfRawData) {
                throw ("RVA 0x{0:X} falls outside raw data of section {1}" -f $Rva, $sec.Name)
            }
            $fileOff = [int]($sec.PointerToRawData + $delta)
            if ($fileOff -lt 0 -or $fileOff -ge $FileLength) {
                throw ("Mapped file offset {0} out of range for RVA 0x{1:X}" -f $fileOff, $Rva)
            }
            return $fileOff
        }
    }
    throw ("Could not map PE RVA 0x{0:X} to any section" -f $Rva)
}

function Read-PeResourceDirectoryEntries {
    param(
        [byte[]]$Bytes,
        [int]$RsrcBaseOffset,
        [int]$DirOffset
    )
    $namedCount = [System.BitConverter]::ToUInt16($Bytes, $DirOffset + 12)
    $idCount = [System.BitConverter]::ToUInt16($Bytes, $DirOffset + 14)
    $total = [int]$namedCount + [int]$idCount
    $entries = @()
    $cursor = $DirOffset + 16
    for ($i = 0; $i -lt $total; $i++) {
        $nameOrId = [System.BitConverter]::ToUInt32($Bytes, $cursor)
        $offsetToData = [System.BitConverter]::ToUInt32($Bytes, $cursor + 4)
        $cursor += 8
        $isName = (($nameOrId -band 0x80000000) -ne 0)
        $isDir = (($offsetToData -band 0x80000000) -ne 0)
        $entries += [PSCustomObject]@{
            IsName     = $isName
            Id         = [uint32]($nameOrId -band 0x7FFFFFFF)
            IsDir      = $isDir
            RelOffset  = [int]($offsetToData -band 0x7FFFFFFF)
        }
    }
    return $entries
}

function Get-PeResourceBytesById {
    param(
        [byte[]]$Bytes,
        [object[]]$Sections,
        [int]$RsrcBaseOffset,
        [uint32]$TypeId,
        [uint32]$NameId
    )
    $typeEntries = @(Read-PeResourceDirectoryEntries -Bytes $Bytes -RsrcBaseOffset $RsrcBaseOffset -DirOffset $RsrcBaseOffset)
    $typeMatch = $typeEntries | Where-Object { (-not $_.IsName) -and $_.Id -eq $TypeId -and $_.IsDir } | Select-Object -First 1
    if ($null -eq $typeMatch) { return $null }

    $nameDirOffset = $RsrcBaseOffset + $typeMatch.RelOffset
    $nameEntries = @(Read-PeResourceDirectoryEntries -Bytes $Bytes -RsrcBaseOffset $RsrcBaseOffset -DirOffset $nameDirOffset)
    $nameMatch = $nameEntries | Where-Object { (-not $_.IsName) -and $_.Id -eq $NameId -and $_.IsDir } | Select-Object -First 1
    if ($null -eq $nameMatch) { return $null }

    $langDirOffset = $RsrcBaseOffset + $nameMatch.RelOffset
    $langEntries = @(Read-PeResourceDirectoryEntries -Bytes $Bytes -RsrcBaseOffset $RsrcBaseOffset -DirOffset $langDirOffset)
    $langMatch = $langEntries | Where-Object { -not $_.IsDir } | Select-Object -First 1
    if ($null -eq $langMatch) { return $null }

    $dataEntryOffset = $RsrcBaseOffset + $langMatch.RelOffset
    $dataRva = [System.BitConverter]::ToUInt32($Bytes, $dataEntryOffset)
    $dataSize = [int][System.BitConverter]::ToUInt32($Bytes, $dataEntryOffset + 4)
    $dataFileOffset = Convert-RvaToFileOffset -Rva $dataRva -Sections $Sections -FileLength $Bytes.Length
    if (($dataFileOffset + $dataSize) -gt $Bytes.Length) {
        throw "PE resource data entry exceeds file size"
    }
    $out = New-Object byte[] $dataSize
    [System.Array]::Copy($Bytes, $dataFileOffset, $out, 0, $dataSize)
    return $out
}

function Inspect-PeBinary {
    param([string]$BinaryPath)

    $bytes = [System.IO.File]::ReadAllBytes($BinaryPath)
    if ($bytes.Length -lt 0x100) {
        throw "Binary is too small to be a valid PE: $BinaryPath"
    }
    $dosMagic = [System.BitConverter]::ToUInt16($bytes, 0)
    if ($dosMagic -ne 0x5A4D) {
        throw "Missing MZ signature in $BinaryPath"
    }
    $peOffset = [int][System.BitConverter]::ToUInt32($bytes, 0x3C)
    $peSig = [System.BitConverter]::ToUInt32($bytes, $peOffset)
    if ($peSig -ne 0x00004550) {
        throw "Missing PE signature in $BinaryPath"
    }

    $coffOffset = $peOffset + 4
    $machine = [System.BitConverter]::ToUInt16($bytes, $coffOffset)
    $numSections = [int][System.BitConverter]::ToUInt16($bytes, $coffOffset + 2)
    $optSize = [int][System.BitConverter]::ToUInt16($bytes, $coffOffset + 16)
    $optOffset = $coffOffset + 20
    $optMagic = [System.BitConverter]::ToUInt16($bytes, $optOffset)
    if ($optMagic -ne 0x020B) {
        throw ("Expected PE32+ (0x020B), got 0x{0:X4}" -f $optMagic)
    }

    $numDataDirs = [int][System.BitConverter]::ToUInt32($bytes, $optOffset + 108)
    if ($numDataDirs -lt 3) {
        throw "PE has fewer than 3 data directories ($numDataDirs)"
    }
    $dataDirBase = $optOffset + 112
    $importRva = [System.BitConverter]::ToUInt32($bytes, $dataDirBase + (1 * 8))
    $importSize = [System.BitConverter]::ToUInt32($bytes, $dataDirBase + (1 * 8) + 4)
    $rsrcRva = [System.BitConverter]::ToUInt32($bytes, $dataDirBase + (2 * 8))
    $rsrcSize = [System.BitConverter]::ToUInt32($bytes, $dataDirBase + (2 * 8) + 4)

    $secTableOffset = $optOffset + $optSize
    $sections = @()
    for ($i = 0; $i -lt $numSections; $i++) {
        $sOff = $secTableOffset + ($i * 40)
        $secName = (Read-AsciiZ -Bytes $bytes -Offset $sOff).Trim([char]0)
        $sections += [PSCustomObject]@{
            Name             = $secName
            VirtualSize      = [System.BitConverter]::ToUInt32($bytes, $sOff + 8)
            VirtualAddress   = [System.BitConverter]::ToUInt32($bytes, $sOff + 12)
            SizeOfRawData    = [System.BitConverter]::ToUInt32($bytes, $sOff + 16)
            PointerToRawData = [System.BitConverter]::ToUInt32($bytes, $sOff + 20)
        }
    }

    if ($importRva -eq 0 -or $importSize -eq 0) {
        throw "PE Import Directory is empty"
    }
    $impOff = Convert-RvaToFileOffset -Rva $importRva -Sections $sections -FileLength $bytes.Length
    $imports = New-Object System.Collections.Generic.List[string]
    while (($impOff + 20) -le $bytes.Length) {
        $origFirstThunk = [System.BitConverter]::ToUInt32($bytes, $impOff)
        $timeDateStamp = [System.BitConverter]::ToUInt32($bytes, $impOff + 4)
        $fwdChain = [System.BitConverter]::ToUInt32($bytes, $impOff + 8)
        $nameRva = [System.BitConverter]::ToUInt32($bytes, $impOff + 12)
        $firstThunk = [System.BitConverter]::ToUInt32($bytes, $impOff + 16)
        if ($origFirstThunk -eq 0 -and $timeDateStamp -eq 0 -and $fwdChain -eq 0 -and $nameRva -eq 0 -and $firstThunk -eq 0) {
            break
        }
        if ($nameRva -ne 0) {
            $nameOff = Convert-RvaToFileOffset -Rva $nameRva -Sections $sections -FileLength $bytes.Length
            $dllName = Read-AsciiZ -Bytes $bytes -Offset $nameOff
            if ($dllName) {
                $imports.Add($dllName)
            }
        }
        $impOff += 20
    }

    if ($rsrcRva -eq 0 -or $rsrcSize -eq 0) {
        throw "PE Resource Directory (.rsrc) is missing"
    }
    $rsrcOff = Convert-RvaToFileOffset -Rva $rsrcRva -Sections $sections -FileLength $bytes.Length
    $manifestBytes = Get-PeResourceBytesById -Bytes $bytes -Sections $sections -RsrcBaseOffset $rsrcOff -TypeId 24 -NameId 1
    $versionBytes = Get-PeResourceBytesById -Bytes $bytes -Sections $sections -RsrcBaseOffset $rsrcOff -TypeId 16 -NameId 1
    $groupIconBytes = Get-PeResourceBytesById -Bytes $bytes -Sections $sections -RsrcBaseOffset $rsrcOff -TypeId 14 -NameId 1

    return [PSCustomObject]@{
        Machine        = $machine
        Imports        = @($imports.ToArray())
        ManifestBytes  = $manifestBytes
        VersionBytes   = $versionBytes
        GroupIconBytes = $groupIconBytes
    }
}

function Read-LineWithTimeout {
    param(
        [System.IO.StreamReader]$Reader,
        [int]$TimeoutMs,
        [string]$Label
    )
    $task = $Reader.ReadLineAsync()
    if (-not $task.Wait($TimeoutMs)) {
        throw "Timed out after ${TimeoutMs}ms waiting for MCP response ($Label)"
    }
    $line = $task.Result
    if ($null -eq $line) {
        throw "MCP stdout closed before receiving response ($Label)"
    }
    return $line
}

function Invoke-ProcessWithTimeout {
    param(
        [string]$FilePath,
        [string]$Arguments,
        [int]$TimeoutMs,
        [hashtable]$EnvOverrides = @{}
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    foreach ($k in $EnvOverrides.Keys) {
        $psi.Environment[$k] = [string]$EnvOverrides[$k]
    }

    $proc = [System.Diagnostics.Process]::Start($psi)
    try {
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($TimeoutMs)) {
            try { $proc.Kill() } catch {}
            throw "Command '$FilePath $Arguments' timed out after ${TimeoutMs}ms"
        }
        [void]$stdoutTask.Wait(5000)
        [void]$stderrTask.Wait(5000)
        return [PSCustomObject]@{
            ExitCode = $proc.ExitCode
            Stdout   = $stdoutTask.Result
            Stderr   = $stderrTask.Result
        }
    } finally {
        if (-not $proc.HasExited) {
            try { $proc.Kill() } catch {}
        }
        $proc.Dispose()
    }
}

# 1. Resolve binary path and expected version
$resolvedExe = (Resolve-Path -LiteralPath $ExePath).Path
$cargoToml = Find-RepoCargoToml
$cargoVersion = $null
if ($cargoToml) {
    $cargoVersion = Get-CargoPackageVersion -CargoTomlPath $cargoToml
}

$targetVersion = $ExpectedVersion.Trim()
if (-not $targetVersion -and $cargoVersion) {
    $targetVersion = $cargoVersion
}

if ($CheckTag) {
    $normalizedTag = $CheckTag.Trim()
    if ($normalizedTag.StartsWith('refs/tags/')) {
        $normalizedTag = $normalizedTag.Substring('refs/tags/'.Length)
    }
    if ($normalizedTag.StartsWith('v')) {
        $normalizedTag = $normalizedTag.Substring(1)
    }
    if (-not $cargoVersion) {
        throw "Cannot verify tag '$CheckTag' because Cargo.toml was not found"
    }
    if ($normalizedTag -ne $cargoVersion) {
        throw "Tag version '$normalizedTag' (from '$CheckTag') does not match Cargo.toml version '$cargoVersion'"
    }
    if ($targetVersion -and $normalizedTag -ne $targetVersion) {
        throw "Tag version '$normalizedTag' does not match ExpectedVersion '$targetVersion'"
    }
    $targetVersion = $cargoVersion
    Write-Host "[OK] Tag '$CheckTag' matches Cargo.toml version '$cargoVersion'"
}

# 2. Verify --version
$verRes = Invoke-ProcessWithTimeout -FilePath $resolvedExe -Arguments '--version' -TimeoutMs $TimeoutMs -EnvOverrides @{ FASTSH_NO_METRICS = '1' }
if ($verRes.ExitCode -ne 0) {
    throw "fastsh --version failed (exit $($verRes.ExitCode)): $($verRes.Stderr)"
}
$verOut = $verRes.Stdout.Trim()
if ($targetVersion) {
    if ($verOut -ne "fastsh $targetVersion") {
        throw "Unexpected --version output: '$verOut' (expected 'fastsh $targetVersion')"
    }
} elseif ($verOut -notmatch '^fastsh\s+\d+\.\d+\.\d+') {
    throw "Unexpected --version output: '$verOut'"
}
Write-Host "[OK] --version: $verOut"

# 3. Verify PE architecture, +crt-static imports, RT_MANIFEST (longPathAware), and RT_VERSION
$pe = Inspect-PeBinary -BinaryPath $resolvedExe
$peArch = switch ($pe.Machine) {
    0x8664 { 'amd64' }
    0xAA64 { 'arm64' }
    default { throw ("Unexpected PE COFF Machine 0x{0:X4} (expected 0x8664 amd64 or 0xAA64 arm64)" -f $pe.Machine) }
}
if ($ExpectedArch) {
    $normExpected = switch ($ExpectedArch.Trim().ToLowerInvariant()) {
        'x86_64' { 'amd64' }
        'amd64'  { 'amd64' }
        'aarch64' { 'arm64' }
        'arm64'  { 'arm64' }
        default  { throw "Unsupported -ExpectedArch '$ExpectedArch' (expected amd64/x86_64 or arm64/aarch64)" }
    }
    if ($peArch -ne $normExpected) {
        throw "PE architecture mismatch: binary is '$peArch' (Machine 0x$($pe.Machine.ToString('X4'))), expected '$normExpected'"
    }
}
Write-Host "[OK] PE32+ architecture verified ($peArch, Machine=0x$($pe.Machine.ToString('X4')))"

if ($pe.Imports.Count -eq 0) {
    throw "PE import parser returned 0 DLLs (invalid PE or parser failure)"
}
$hasKernel32 = @($pe.Imports | Where-Object { $_ -ieq 'KERNEL32.dll' }).Count -gt 0
if (-not $hasKernel32) {
    throw "Expected KERNEL32.dll in PE imports, got: $($pe.Imports -join ', ')"
}
$forbiddenDynamicCrt = @($pe.Imports | Where-Object {
    $_ -imatch '^(vcruntime\d*.*|msvcp\d*.*|ucrtbase.*|api-ms-win-crt-.*)\.dll$'
})
if ($forbiddenDynamicCrt.Count -gt 0) {
    throw "Binary is NOT statically linked (+crt-static violated); found dynamic CRT DLL imports: $($forbiddenDynamicCrt -join ', ')"
}
Write-Host "[OK] +crt-static PE imports verified ($($pe.Imports.Count) DLLs, zero VCRUNTIME/CRT DLLs)"

if ($null -eq $pe.ManifestBytes -or $pe.ManifestBytes.Length -eq 0) {
    throw "Embedded RT_MANIFEST (24/1) missing from PE resources"
}
$manifestXml = [System.Text.Encoding]::UTF8.GetString($pe.ManifestBytes)
if ($manifestXml -notmatch '<longPathAware>\s*true\s*</longPathAware>') {
    throw "Embedded RT_MANIFEST missing <longPathAware>true</longPathAware>"
}
if ($manifestXml -notmatch 'requestedExecutionLevel[^>]*level\s*=\s*"asInvoker"') {
    throw "Embedded RT_MANIFEST missing asInvoker requestedExecutionLevel"
}
if ($manifestXml -notmatch ('processorArchitecture\s*=\s*"' + [regex]::Escape($peArch) + '"')) {
    throw "Embedded RT_MANIFEST processorArchitecture does not match PE architecture '$peArch'"
}
Write-Host "[OK] Embedded RT_MANIFEST verified (arch=$peArch, longPathAware=true, asInvoker)"

if ($null -eq $pe.VersionBytes -or $pe.VersionBytes.Length -lt 52) {
    throw "Embedded RT_VERSION (16/1) missing or truncated in PE resources"
}
if ($null -eq $pe.GroupIconBytes -or $pe.GroupIconBytes.Length -eq 0) {
    throw "Embedded RT_GROUP_ICON (14/1) missing from PE resources"
}
$fvi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($resolvedExe)
if ($fvi.OriginalFilename -ne 'fastsh.exe') {
    throw "Unexpected FileVersionInfo.OriginalFilename: '$($fvi.OriginalFilename)'"
}
if ($fvi.ProductName -ne 'fastsh') {
    throw "Unexpected FileVersionInfo.ProductName: '$($fvi.ProductName)'"
}
if (-not $fvi.FileDescription) {
    throw "FileVersionInfo.FileDescription is empty"
}
if ($targetVersion) {
    if ($fvi.FileVersion -ne $targetVersion -or $fvi.ProductVersion -ne $targetVersion) {
        throw "FileVersionInfo mismatch: FileVersion='$($fvi.FileVersion)' ProductVersion='$($fvi.ProductVersion)' (expected '$targetVersion')"
    }
}
Write-Host "[OK] Embedded RT_VERSION verified ($($fvi.ProductName) $($fvi.FileVersion), OriginalFilename=$($fvi.OriginalFilename))"

# 4. Verify fastsh doctor
$doctorTimeout = [Math]::Max($TimeoutMs, 30000)
$docRes = Invoke-ProcessWithTimeout -FilePath $resolvedExe -Arguments 'doctor' -TimeoutMs $doctorTimeout -EnvOverrides @{ FASTSH_NO_METRICS = '1' }
if ($docRes.ExitCode -ne 0) {
    throw "fastsh doctor failed (exit $($docRes.ExitCode)): $($docRes.Stderr)"
}
if ($docRes.Stdout -notmatch 'fastsh doctor' -or $docRes.Stdout -notmatch 'piped `\| rg` self-test:\s+PASS') {
    throw "fastsh doctor output missing expected PASS markers:`n$($docRes.Stdout)"
}
Write-Host "[OK] fastsh doctor passed"

# 5. Verify live MCP tools/list & tools/call (run + run_batch) with drained stderr and timeouts
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $resolvedExe
$psi.Arguments = 'mcp'
$psi.UseShellExecute = $false
$psi.RedirectStandardInput = $true
$psi.RedirectStandardOutput = $true
$psi.RedirectStandardError = $true
$psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
$psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
$psi.Environment['FASTSH_NO_METRICS'] = '1'

$proc = [System.Diagnostics.Process]::Start($psi)
try {
    $stderrTask = $proc.StandardError.ReadToEndAsync()

    $initReq = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"verify-release","version":"1.0"}}}'
    $initedNotif = '{"jsonrpc":"2.0","method":"notifications/initialized"}'
    $listReq = '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}'
    $runCallReq = '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run","arguments":{"cmd":"echo mcp_verify_run_ok"}}}'
    $batchCallReq = '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run_batch","arguments":{"cmds":["echo mcp_batch_one","echo mcp_batch_two"]}}}'

    $proc.StandardInput.WriteLine($initReq)
    $proc.StandardInput.Flush()
    $initLine = Read-LineWithTimeout -Reader $proc.StandardOutput -TimeoutMs $TimeoutMs -Label 'initialize'
    $initJson = $initLine | ConvertFrom-Json
    if ($initJson.id -ne 1 -or $null -eq $initJson.result) {
        throw "Invalid MCP initialize response: $initLine"
    }

    $proc.StandardInput.WriteLine($initedNotif)
    $proc.StandardInput.WriteLine($listReq)
    $proc.StandardInput.Flush()
    $listLine = Read-LineWithTimeout -Reader $proc.StandardOutput -TimeoutMs $TimeoutMs -Label 'tools/list'
    if ($listLine -match '"anyOf"' -or $listLine -match '"oneOf"') {
        throw "MCP tools/list schema contains forbidden anyOf/oneOf"
    }
    $listJson = $listLine | ConvertFrom-Json
    $toolNames = @($listJson.result.tools | ForEach-Object { $_.name })
    if ($toolNames.Count -ne 3 -or ($toolNames -join ',') -ne 'run,run_batch,session') {
        throw "Unexpected MCP tools: $($toolNames -join ',')"
    }

    $proc.StandardInput.WriteLine($runCallReq)
    $proc.StandardInput.Flush()
    $runLine = Read-LineWithTimeout -Reader $proc.StandardOutput -TimeoutMs $TimeoutMs -Label 'tools/call run'
    $runJson = $runLine | ConvertFrom-Json
    $runErrProp = $runJson.result.PSObject.Properties['isError']
    if ($null -ne $runErrProp -and $runErrProp.Value -eq $true) {
        throw "MCP tools/call run returned isError=true: $runLine"
    }
    $runText = ($runJson.result.content | ForEach-Object { $_.text }) -join "`n"
    if ($runText -notmatch 'mcp_verify_run_ok') {
        throw "MCP tools/call run output missing expected marker: $runText"
    }

    $proc.StandardInput.WriteLine($batchCallReq)
    $proc.StandardInput.Flush()
    $batchLine = Read-LineWithTimeout -Reader $proc.StandardOutput -TimeoutMs $TimeoutMs -Label 'tools/call run_batch'
    $batchJson = $batchLine | ConvertFrom-Json
    $batchErrProp = $batchJson.result.PSObject.Properties['isError']
    if ($null -ne $batchErrProp -and $batchErrProp.Value -eq $true) {
        throw "MCP tools/call run_batch returned isError=true: $batchLine"
    }
    $batchText = ($batchJson.result.content | ForEach-Object { $_.text }) -join "`n"
    if ($batchText -notmatch 'mcp_batch_one' -or $batchText -notmatch 'mcp_batch_two') {
        throw "MCP tools/call run_batch output missing expected markers: $batchText"
    }

    $proc.StandardInput.Close()
    if (-not $proc.WaitForExit(5000)) {
        $proc.Kill()
        throw "MCP server did not exit cleanly after stdin close"
    }
    [void]$stderrTask.Wait(5000)
    if ($proc.ExitCode -ne 0) {
        throw "MCP server exited with code $($proc.ExitCode): $($stderrTask.Result)"
    }
    Write-Host "[OK] Live MCP verified (tools/list: $($toolNames -join ', '); 0 anyOf/oneOf; tools/call run + run_batch OK)"
} finally {
    if (-not $proc.HasExited) {
        try { $proc.Kill() } catch {}
    }
    $proc.Dispose()
}

# 6. Optional SHA256SUMS.txt verification (LF-only, no CRLF, hash match)
if ($ShaSumsPath) {
    $resolvedSha = (Resolve-Path -LiteralPath $ShaSumsPath).Path
    $shaBytes = [System.IO.File]::ReadAllBytes($resolvedSha)
    if ($shaBytes.Length -eq 0) {
        throw "SHA256SUMS file is empty: $resolvedSha"
    }
    if ($shaBytes -contains [byte]0x0D) {
        throw "SHA256SUMS file contains CR (CRLF line endings forbidden): $resolvedSha"
    }
    if ($shaBytes[$shaBytes.Length - 1] -ne [byte]0x0A) {
        throw "SHA256SUMS file must end with LF (\n): $resolvedSha"
    }

    $shaText = [System.Text.Encoding]::UTF8.GetString($shaBytes)
    $exeHash = (Get-FileHash -LiteralPath $resolvedExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $exeLeaf = Split-Path -Leaf $resolvedExe
    $matched = $false
    $lines = @($shaText -split "`n" | Where-Object { $_.Length -gt 0 })
    if ($lines.Count -eq 0) {
        throw "SHA256SUMS file contains no entries: $resolvedSha"
    }
    foreach ($line in $lines) {
        if ($line -notmatch '^([0-9a-f]{64})  (\S+)$') {
            throw "Invalid SHA256SUMS line format: '$line'"
        }
        $entryHash = $Matches[1]
        $entryFile = $Matches[2]
        if ($entryFile -eq $exeLeaf -or $lines.Count -eq 1) {
            if ($entryHash -ne $exeHash) {
                throw "SHA256 mismatch for '$entryFile': expected '$entryHash', actual '$exeHash'"
            }
            $matched = $true
        }
    }
    if (-not $matched) {
        throw "No matching entry for '$exeLeaf' in $resolvedSha"
    }
    Write-Host "[OK] SHA256SUMS.txt verified (LF-only, hash=$exeHash)"
}

Write-Host "ALL RELEASE VERIFICATION CHECKS PASSED."
