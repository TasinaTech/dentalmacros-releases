<#
.SYNOPSIS
  Creates, signs, refreshes and checks the signed update manifests that tell
  Dental Macros which version to install.

.DESCRIPTION
  A manifest says, for one channel (stable or beta), which version is
  current, where its files are, and the size and SHA-256 of each file. For
  the portable zip, it also lists every file inside it. Dental Macros
  installs an update only when the manifest's signature verifies under a key
  built into the app (src\update_keys.h). The full design is in
  docs\update-channel.md.

  The file is a DSSE envelope (the format used by in-toto and Sigstore). The
  signature covers the exact payload bytes and their type, so nothing
  depends on how JSON is formatted. Signatures are ECDSA P-256 with SHA-256,
  stored as the raw 64 bytes r||s, which is what Windows CNG verifies.

  Modes:
    -NewKey   Create a signing key. Writes the private key (PKCS#8, base64)
              to -OutFile and prints the line to add to src\update_keys.h.
    -Create   Build and sign the manifest for the release files in -Dist.
    -Refresh  Sign an existing manifest again with a new expiry date.
    -Verify   Check a manifest against the keys in src\update_keys.h.
    -SelfTest Check this script against throwaway keys and releases.

  -Create and -Refresh read the private key from the environment variable
  UPDATE_SIGNING_KEY. The key is never a parameter, so it never appears in a
  command line or a log. Each signed manifest is checked against the keys
  built into the app before it is written, so a manifest the app would
  refuse is never published.

  Works in Windows PowerShell 5.1 and PowerShell 7, on Windows.
#>
[CmdletBinding(DefaultParameterSetName = 'Verify')]
param(
    [Parameter(ParameterSetName = 'NewKey', Mandatory = $true)]
    [switch]$NewKey,

    [Parameter(ParameterSetName = 'Create', Mandatory = $true)]
    [switch]$Create,

    [Parameter(ParameterSetName = 'Refresh', Mandatory = $true)]
    [switch]$Refresh,

    [Parameter(ParameterSetName = 'Verify', Mandatory = $true)]
    [switch]$Verify,

    [Parameter(ParameterSetName = 'SelfTest', Mandatory = $true)]
    [switch]$SelfTest,

    # The name of the key, as listed in src\update_keys.h.
    [Parameter(ParameterSetName = 'NewKey', Mandatory = $true)]
    [Parameter(ParameterSetName = 'Create', Mandatory = $true)]
    [Parameter(ParameterSetName = 'Refresh', Mandatory = $true)]
    [ValidatePattern('^[A-Za-z0-9._-]{1,64}$')]
    [string]$KeyId,

    [Parameter(ParameterSetName = 'Create', Mandatory = $true)]
    [string]$Version,

    [Parameter(ParameterSetName = 'Create', Mandatory = $true)]
    [Parameter(ParameterSetName = 'Verify')]
    [ValidateSet('stable', 'beta')]
    [string]$Channel,

    [Parameter(ParameterSetName = 'Create')]
    [string]$Dist = 'dist',

    # Plain text or Markdown shown in the app's update window.
    [Parameter(ParameterSetName = 'Create', Mandatory = $true)]
    [string]$NotesFile,

    # Share of installs offered the update by the automatic check. A manual
    # "Check for updates" is always offered it.
    [Parameter(ParameterSetName = 'Create')]
    [ValidateRange(0, 100)]
    [int]$RolloutPercent = 100,

    [Parameter(ParameterSetName = 'Create')]
    [Parameter(ParameterSetName = 'Refresh')]
    [ValidateRange(1, 60)]
    [int]$ValidDays = 30,

    # The public repository the release files are attached to.
    [Parameter(ParameterSetName = 'Create')]
    [ValidatePattern('^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$')]
    [string]$ReleasesRepo = 'TasinaTech/dentalmacros-releases',

    [Parameter(ParameterSetName = 'Refresh', Mandatory = $true)]
    [Parameter(ParameterSetName = 'Verify', Mandatory = $true)]
    [string]$InFile,

    [Parameter(ParameterSetName = 'NewKey', Mandatory = $true)]
    [Parameter(ParameterSetName = 'Create', Mandatory = $true)]
    [Parameter(ParameterSetName = 'Refresh', Mandatory = $true)]
    [string]$OutFile,

    # The app's key list. Only tests point this anywhere else.
    [Parameter(ParameterSetName = 'Create')]
    [Parameter(ParameterSetName = 'Refresh')]
    [Parameter(ParameterSetName = 'Verify')]
    [string]$KeysFile,

    # The channel's manifest as published now. -Create refuses to put an
    # older version on the channel than the one it names.
    [Parameter(ParameterSetName = 'Create')]
    [string]$Current
)

Set-StrictMode -Version 3
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

# Must match src\updater.cpp.
$PayloadType = 'application/vnd.dentalmacros.update+json'
$Product = 'Dental Macros'

$Utf8 = New-Object System.Text.UTF8Encoding($false)
$KeysHeader = Join-Path $PSScriptRoot '..\src\update_keys.h'
if ($KeysFile) { $KeysHeader = $KeysFile }

Add-Type -AssemblyName System.Core
$Cng = [System.Security.Cryptography.CngKey]
$KeyFormat = [System.Security.Cryptography.CngKeyBlobFormat]
$Sha256Alg = [System.Security.Cryptography.HashAlgorithmName]::SHA256

function ConvertTo-Hex([byte[]]$Bytes) {
    ($Bytes | ForEach-Object { $_.ToString('x2') }) -join ''
}

function ConvertFrom-Hex([string]$Hex) {
    $out = New-Object byte[] ($Hex.Length / 2)
    for ($i = 0; $i -lt $out.Length; $i++) {
        $out[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16)
    }
    , $out
}

function Get-Sha256Hex([byte[]]$Bytes) {
    $h = [System.Security.Cryptography.SHA256]::Create()
    try { ConvertTo-Hex $h.ComputeHash($Bytes) } finally { $h.Dispose() }
}

function Get-StreamSha256Hex([System.IO.Stream]$Stream) {
    $h = [System.Security.Cryptography.SHA256]::Create()
    try { ConvertTo-Hex $h.ComputeHash($Stream) } finally { $h.Dispose() }
}

function Get-UtcStamp([datetime]$When) {
    $When.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ',
        [System.Globalization.CultureInfo]::InvariantCulture)
}

# DSSE pre-authentication encoding: what is actually signed.
#   "DSSEv1" SP len(type) SP type SP len(body) SP body   (lengths in bytes)
function Get-Pae([string]$Type, [byte[]]$Body) {
    $typeBytes = $Utf8.GetBytes($Type)
    $head = $Utf8.GetBytes("DSSEv1 $($typeBytes.Length) $Type $($Body.Length) ")
    $all = New-Object byte[] ($head.Length + $Body.Length)
    [Array]::Copy($head, 0, $all, 0, $head.Length)
    [Array]::Copy($Body, 0, $all, $head.Length, $Body.Length)
    , $all
}

# --- keys -------------------------------------------------------------------

# X||Y (64 bytes) of a CNG key, as 128 hex characters.
function Get-PublicHex($Key) {
    $pub = $Key.Export($KeyFormat::EccPublicBlob)          # 8-byte header + X + Y
    if ($pub.Length -ne 72 -or [BitConverter]::ToUInt32($pub, 0) -ne 0x31534345) {
        throw 'The key is not an ECDSA P-256 key.'
    }
    ConvertTo-Hex ($pub[8..71])
}

function Import-PublicKey([string]$Hex) {
    if ($Hex -cnotmatch '^[0-9a-f]{128}$') { throw 'A public key must be 128 lower-case hex characters.' }
    $blob = New-Object byte[] 72
    [BitConverter]::GetBytes([uint32]0x31534345).CopyTo($blob, 0)   # BCRYPT_ECDSA_PUBLIC_P256_MAGIC
    [BitConverter]::GetBytes([uint32]32).CopyTo($blob, 4)
    (ConvertFrom-Hex $Hex).CopyTo($blob, 8)
    $Cng::Import($blob, $KeyFormat::EccPublicBlob)
}

function Import-PrivateKey([string]$Base64) {
    try {
        $bytes = [Convert]::FromBase64String($Base64.Trim())
        $key = $Cng::Import($bytes, $KeyFormat::Pkcs8PrivateBlob)
    } catch {
        throw 'UPDATE_SIGNING_KEY is not a PKCS#8 private key in base64.'
    }
    if ($key.Algorithm -eq [System.Security.Cryptography.CngAlgorithm]::ECDsaP256) { return $key }
    # A P-256 key saved by another tool (OpenSSL, .NET) is labelled only as
    # an EC key, and Windows imports it as ECDH_P256, which cannot sign and
    # does not let its private half be exported. Read its numbers with .NET
    # (PowerShell 7) and rebuild it as an ECDSA P-256 key.
    $key.Dispose()
    if (-not ([System.Security.Cryptography.ECDsa].GetMethod('ImportPkcs8PrivateKey'))) {
        throw 'UPDATE_SIGNING_KEY is a generic EC key; run this script with PowerShell 7 to use it.'
    }
    $ec = [System.Security.Cryptography.ECDsa]::Create()
    $blob = New-Object byte[] 104
    try {
        $read = 0
        $ec.ImportPkcs8PrivateKey([byte[]]$bytes, [ref]$read)
        $p = $ec.ExportParameters($true)
        if ($p.Curve.Oid.Value -ne '1.2.840.10045.3.1.7' -or $p.D.Length -ne 32) {
            throw 'The key is not an ECDSA P-256 key.'
        }
        # BCRYPT_ECCKEY_BLOB: magic ECS2 (ECDSA P-256 private), 32, X, Y, D.
        [BitConverter]::GetBytes([uint32]0x32534345).CopyTo($blob, 0)
        [BitConverter]::GetBytes([uint32]32).CopyTo($blob, 4)
        $p.Q.X.CopyTo($blob, 8); $p.Q.Y.CopyTo($blob, 40); $p.D.CopyTo($blob, 72)
        [Array]::Clear($p.D, 0, $p.D.Length)
        $Cng::Import($blob, $KeyFormat::EccPrivateBlob)
    } finally {
        [Array]::Clear($blob, 0, $blob.Length)
        [Array]::Clear($bytes, 0, $bytes.Length)
        $ec.Dispose()
    }
}

function New-SigningKey {
    $p = New-Object System.Security.Cryptography.CngKeyCreationParameters
    $p.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
    # [NullString]: a plain $null would become "" and create a saved, named key.
    $Cng::Create([System.Security.Cryptography.CngAlgorithm]::ECDsaP256, [NullString]::Value, $p)
}

# The keys built into the app: keyid -> public key hex.
function Read-AppKeys([string]$Path = $KeysHeader) {
    $text = Get-Content -LiteralPath $Path -Raw
    $keys = @{}
    foreach ($m in [regex]::Matches($text, '\{\s*"([A-Za-z0-9._-]{1,64})"\s*,\s*"([0-9a-f]{128})"\s*\}')) {
        $keys[$m.Groups[1].Value] = $m.Groups[2].Value
    }
    if ($keys.Count -eq 0) { throw "No update keys found in $Path." }
    $keys
}

function Read-SigningKey {
    $b64 = [Environment]::GetEnvironmentVariable('UPDATE_SIGNING_KEY')
    if ([string]::IsNullOrWhiteSpace($b64)) {
        throw 'Set UPDATE_SIGNING_KEY to the private key (PKCS#8, base64).'
    }
    Import-PrivateKey $b64
}

# --- envelopes --------------------------------------------------------------

function New-Envelope([byte[]]$Payload, $Key, [string]$Id) {
    $ecdsa = New-Object System.Security.Cryptography.ECDsaCng($Key)
    try {
        $sig = $ecdsa.SignData((Get-Pae $PayloadType $Payload), $Sha256Alg)
    } finally { $ecdsa.Dispose() }
    if ($sig.Length -ne 64) { throw 'Unexpected signature length.' }
    # Written by hand so the layout never depends on ConvertTo-Json.
    '{"payloadType":"' + $PayloadType + '","payload":"' + [Convert]::ToBase64String($Payload) +
    '","signatures":[{"keyid":"' + $Id + '","sig":"' + [Convert]::ToBase64String($sig) + '"}]}'
}

# Verifies an envelope against $Keys (keyid -> hex). Returns the payload
# bytes, or throws with the reason.
function Open-Envelope([string]$Text, [hashtable]$Keys) {
    try { $env = $Text | ConvertFrom-Json } catch { throw 'The manifest is not valid JSON.' }
    foreach ($name in 'payloadType', 'payload', 'signatures') {
        if (-not ($env.PSObject.Properties.Name -contains $name)) { throw "The manifest has no '$name'." }
    }
    if ($env.payloadType -ne $PayloadType) { throw 'The manifest has the wrong payload type.' }
    try { $payload = [Convert]::FromBase64String($env.payload) } catch { throw 'The payload is not base64.' }
    $pae = Get-Pae $PayloadType $payload
    foreach ($s in @($env.signatures)) {
        if (-not $Keys.ContainsKey([string]$s.keyid)) { continue }
        try { $sig = [Convert]::FromBase64String($s.sig) } catch { continue }
        if ($sig.Length -ne 64) { continue }
        $pub = Import-PublicKey $Keys[[string]$s.keyid]
        $ecdsa = New-Object System.Security.Cryptography.ECDsaCng($pub)
        try {
            if ($ecdsa.VerifyData($pae, $sig, $Sha256Alg)) { return , $payload }
        } finally { $ecdsa.Dispose() }
    }
    throw 'No signature on the manifest verifies under a key built into the app.'
}

# Signs, checks the result against the app's keys, then writes it.
function Save-Envelope([byte[]]$Payload, $Key, [string]$Id, [hashtable]$AppKeys, [string]$Path) {
    if (-not $AppKeys.ContainsKey($Id)) {
        throw "Key '$Id' is not built into the app (src\update_keys.h)."
    }
    if ((Get-PublicHex $Key) -ne $AppKeys[$Id]) {
        throw "UPDATE_SIGNING_KEY is not the private half of key '$Id' in src\update_keys.h."
    }
    $text = New-Envelope $Payload $Key $Id
    $null = Open-Envelope $text $AppKeys
    [System.IO.File]::WriteAllText($Path, $text, $Utf8)
}

# --- manifests --------------------------------------------------------------

# One release file's entry, and for the zip every file inside it.
function Get-FileEntry([string]$Kind, [string]$Path, [string]$BaseUrl) {
    $item = Get-Item -LiteralPath $Path
    $entry = [ordered]@{
        kind   = $Kind
        name   = $item.Name
        url    = "$BaseUrl/$($item.Name)"
        size   = [long]$item.Length
        sha256 = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($item.FullName))
    }
    if ($Kind -eq 'portable') {
        $contents = @()
        $zip = [System.IO.Compression.ZipFile]::OpenRead($item.FullName)
        try {
            foreach ($e in $zip.Entries) {
                $p = $e.FullName.Replace('\', '/')
                if ($p.EndsWith('/')) { continue }           # folder entry
                # The app takes only DentalMacros/<file>: one folder, no more,
                # and a name Windows keeps as it is (the same rule as
                # validContentPath in src\update_manifest.cpp).
                if ($p -cnotmatch '^DentalMacros/[A-Za-z0-9._ -]{1,100}$' -or $p -match '/\.\.?$' -or
                    $p -match '[. ]$' -or $p -match '/ ') {
                    throw "The zip holds '$p'. Only files directly inside DentalMacros/ can be updated."
                }
                $s = $e.Open()
                try { $hash = Get-StreamSha256Hex $s } finally { $s.Dispose() }
                $contents += [ordered]@{ path = $p; size = [long]$e.Length; sha256 = $hash }
            }
        } finally { $zip.Dispose() }
        if (-not ($contents | Where-Object { $_.path -eq 'DentalMacros/DentalMacros.exe' })) {
            throw 'The zip has no DentalMacros/DentalMacros.exe.'
        }
        $entry.contents = $contents
    }
    $entry
}

function New-Payload([string]$Ver, [string]$Chan, [string]$DistDir, [string]$Notes,
                     [int]$Rollout, [int]$Days, [string]$Repo, [datetime]$Now) {
    # Spelled exactly as the app writes versions (no leading zeros, a lower-case
    # pre-release), because the app refuses a manifest whose version it
    # would spell differently.
    if ($Ver -cnotmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(\.[1-9]\d*)?(-[0-9a-z][0-9a-z.-]*)?$') {
        throw "'$Ver' is not a version written the way the app writes it (for example 1.0.0 or 1.1.0-beta)."
    }
    if ($Notes.Length -gt 20000) { throw 'The release notes are longer than 20,000 characters.' }
    $base = "https://github.com/$Repo/releases/download/v$Ver"
    $files = @()
    $setup = Join-Path $DistDir "DentalMacros-Setup-$Ver.exe"
    $zip = Join-Path $DistDir "DentalMacros-$Ver.zip"
    if (Test-Path -LiteralPath $setup) { $files += Get-FileEntry 'installer' $setup $base }
    if (Test-Path -LiteralPath $zip) { $files += Get-FileEntry 'portable' $zip $base }
    if ($files.Count -eq 0) { throw "No release files for $Ver in $DistDir." }
    $p = [ordered]@{
        schema         = 1
        product        = $Product
        channel        = $Chan
        version        = $Ver
        published      = Get-UtcStamp $Now
        expires        = Get-UtcStamp $Now.AddDays($Days)
        rolloutPercent = $Rollout
        page           = "https://github.com/$Repo/releases/tag/v$Ver"
        notes          = $Notes
        files          = $files
    }
    , $Utf8.GetBytes(($p | ConvertTo-Json -Depth 10 -Compress))
}

# The same manifest with a new published and expires date.
function Update-Payload([byte[]]$Payload, [int]$Days, [datetime]$Now) {
    $p = $Utf8.GetString($Payload) | ConvertFrom-Json
    if ($p.schema -ne 1 -or $p.product -ne $Product) { throw 'This is not a Dental Macros manifest this script knows.' }
    $p.published = Get-UtcStamp $Now
    $p.expires = Get-UtcStamp $Now.AddDays($Days)
    , $Utf8.GetBytes(($p | ConvertTo-Json -Depth 10 -Compress))
}

# Compares two versions the way the app does (src\updater.cpp,
# compareVersions): numbers first, then a final release ranks above its
# pre-releases, and pre-release parts compare as numbers when both are.
# Returns -1, 0 or 1.
function Compare-AppVersion([string]$A, [string]$B) {
    $pa = $A -split '-', 2
    $pb = $B -split '-', 2
    $na = @($pa[0] -split '\.' | ForEach-Object { [long]$_ }) + @(0, 0, 0, 0)
    $nb = @($pb[0] -split '\.' | ForEach-Object { [long]$_ }) + @(0, 0, 0, 0)
    for ($i = 0; $i -lt 4; $i++) {
        if ($na[$i] -ne $nb[$i]) { if ($na[$i] -lt $nb[$i]) { return -1 } else { return 1 } }
    }
    $ra = if ($pa.Count -gt 1) { $pa[1] } else { '' }
    $rb = if ($pb.Count -gt 1) { $pb[1] } else { '' }
    if (-not $ra -and -not $rb) { return 0 }
    if (-not $ra) { return 1 }
    if (-not $rb) { return -1 }
    $ia = $ra.Split('.')
    $ib = $rb.Split('.')
    for ($i = 0; $i -lt [Math]::Max($ia.Count, $ib.Count); $i++) {
        if ($i -ge $ia.Count) { return -1 }
        if ($i -ge $ib.Count) { return 1 }
        $x = 0L; $y = 0L
        if ([long]::TryParse($ia[$i], [ref]$x) -and [long]::TryParse($ib[$i], [ref]$y) -and
            $ia[$i] -cmatch '^\d{1,6}$' -and $ib[$i] -cmatch '^\d{1,6}$') {
            if ($x -ne $y) { if ($x -lt $y) { return -1 } else { return 1 } }
        } else {
            $c = [string]::CompareOrdinal($ia[$i], $ib[$i])
            if ($c -ne 0) { if ($c -lt 0) { return -1 } else { return 1 } }
        }
    }
    0
}

function Get-Summary([byte[]]$Payload) {
    $p = $Utf8.GetString($Payload) | ConvertFrom-Json
    [pscustomobject]@{
        Channel        = $p.channel
        Version        = $p.version
        Published      = $p.published
        Expires        = $p.expires
        RolloutPercent = $p.rolloutPercent
        Files          = (@($p.files) | ForEach-Object { "$($_.name) ($($_.size) bytes)" }) -join ', '
    }
}

# --- self-test --------------------------------------------------------------

# PowerShell 7's ConvertFrom-Json turns date text into [datetime]; 5.1 keeps
# the text. Either way, give the stamp as the manifest writes it.
function Get-StampText($Value) {
    if ($Value -is [datetime]) { Get-UtcStamp $Value } else { [string]$Value }
}

function Invoke-SelfTest {
    $script:failures = 0
    $script:count = 0
    function Check([string]$Name, [scriptblock]$Body, [string]$ExpectError) {
        $script:count++
        $got = $null
        try { & $Body | Out-Null } catch { $got = $_.Exception.Message }
        $pass = if ($ExpectError) { $got -and $got -like "*$ExpectError*" } else { -not $got }
        if ($pass) { Write-Host "  ok    $Name" }
        else {
            $script:failures++
            Write-Host "  FAIL  $Name" -ForegroundColor Red
            Write-Host "        expected: $(if ($ExpectError) { $ExpectError } else { 'success' }); got: $(if ($got) { $got } else { 'success' })"
        }
    }

    $root = Join-Path ([System.IO.Path]::GetTempPath()) ("dm-manifest-test-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $root | Out-Null
    try {
        $key = New-SigningKey
        $other = New-SigningKey
        $keys = @{ 'test-1' = (Get-PublicHex $key) }
        $now = [datetime]::new(2026, 12, 3, 10, 0, 0, [DateTimeKind]::Utc)

        # A small release: an "installer" and a zip laid out like the real one.
        $dist = Join-Path $root 'dist'
        New-Item -ItemType Directory -Path $dist | Out-Null
        [System.IO.File]::WriteAllBytes((Join-Path $dist 'DentalMacros-Setup-1.2.3.exe'), [byte[]](77, 90, 1, 2, 3))
        $zipPath = Join-Path $dist 'DentalMacros-1.2.3.zip'
        $z = [System.IO.Compression.ZipFile]::Open($zipPath, 'Create')
        try {
            foreach ($n in 'DentalMacros/DentalMacros.exe', 'DentalMacros/vcruntime140.dll') {
                $w = New-Object System.IO.StreamWriter($z.CreateEntry($n).Open())
                try { $w.Write("content of $n") } finally { $w.Dispose() }
            }
        } finally { $z.Dispose() }

        $payload = New-Payload '1.2.3' 'stable' $dist 'Fixes.' 100 30 'TasinaTech/dentalmacros-releases' $now
        $out = Join-Path $root 'stable.json'
        Save-Envelope $payload $key 'test-1' $keys $out
        $text = [System.IO.File]::ReadAllText($out)

        Check 'a signed manifest verifies' { Open-Envelope $text $keys }
        Check 'the payload round-trips byte for byte' {
            $back = Open-Envelope $text $keys
            if ([Convert]::ToBase64String($back) -ne [Convert]::ToBase64String($payload)) { throw 'payload changed' }
        }
        Check 'the manifest lists sizes, hashes and zip contents' {
            $p = $Utf8.GetString((Open-Envelope $text $keys)) | ConvertFrom-Json
            $inst = @($p.files) | Where-Object kind -eq 'installer'
            $port = @($p.files) | Where-Object kind -eq 'portable'
            if ($inst.size -ne 5) { throw "installer size $($inst.size)" }
            if ($inst.sha256 -ne (Get-Sha256Hex ([byte[]](77, 90, 1, 2, 3)))) { throw 'installer hash' }
            if ($inst.url -ne 'https://github.com/TasinaTech/dentalmacros-releases/releases/download/v1.2.3/DentalMacros-Setup-1.2.3.exe') { throw "url $($inst.url)" }
            if (@($port.contents).Count -ne 2) { throw 'contents count' }
            $exe = @($port.contents) | Where-Object path -eq 'DentalMacros/DentalMacros.exe'
            if ($exe.sha256 -ne (Get-Sha256Hex ($Utf8.GetBytes('content of DentalMacros/DentalMacros.exe')))) { throw 'content hash' }
            if ((Get-StampText $p.expires) -ne '2027-01-02T10:00:00Z' -or (Get-StampText $p.published) -ne '2026-12-03T10:00:00Z') { throw "dates $($p.published) $($p.expires)" }
        }

        $tampered = $text | ConvertFrom-Json
        $bytes = [Convert]::FromBase64String($tampered.payload)
        $bytes[20] = $bytes[20] -bxor 1
        $tampered.payload = [Convert]::ToBase64String($bytes)
        Check 'a changed payload byte is refused' { Open-Envelope ($tampered | ConvertTo-Json -Depth 5) $keys } 'No signature'

        Check 'a manifest signed by another key is refused' {
            Open-Envelope (New-Envelope $payload $other 'test-1') $keys
        } 'No signature'
        Check 'a key id the app does not know is refused' {
            Open-Envelope (New-Envelope $payload $key 'test-9') $keys
        } 'No signature'
        Check 'another payload type is refused' {
            Open-Envelope ($text.Replace($PayloadType, 'application/json')) $keys
        } 'wrong payload type'
        Check 'signing with a key that is not the one named is refused' {
            Save-Envelope $payload $other 'test-1' $keys (Join-Path $root 'x.json')
        } 'not the private half'
        Check 'signing with a key the app does not have is refused' {
            Save-Envelope $payload $key 'test-2' $keys (Join-Path $root 'x.json')
        } 'not built into the app'

        Check 'refresh moves the dates and keeps everything else' {
            $later = $now.AddDays(7)
            $fresh = Update-Payload (Open-Envelope $text $keys) 30 $later
            $a = $Utf8.GetString($payload) | ConvertFrom-Json
            $b = $Utf8.GetString($fresh) | ConvertFrom-Json
            if ((Get-StampText $b.published) -ne '2026-12-10T10:00:00Z' -or (Get-StampText $b.expires) -ne '2027-01-09T10:00:00Z') { throw 'dates' }
            $a.published = $b.published; $a.expires = $b.expires
            if (($a | ConvertTo-Json -Depth 10 -Compress) -ne ($b | ConvertTo-Json -Depth 10 -Compress)) { throw 'content changed' }
        }

        $badZip = Join-Path $dist 'DentalMacros-1.2.4.zip'
        $z = [System.IO.Compression.ZipFile]::Open($badZip, 'Create')
        try { $null = $z.CreateEntry('DentalMacros/sub/evil.dll') } finally { $z.Dispose() }
        Check 'a zip with a nested folder is refused' {
            New-Payload '1.2.4' 'stable' $dist 'x' 100 30 'TasinaTech/dentalmacros-releases' $now
        } 'Only files directly inside'

        Check 'a missing release is refused' {
            New-Payload '9.9.9' 'stable' $dist 'x' 100 30 'TasinaTech/dentalmacros-releases' $now
        } 'No release files'

        foreach ($bad in '1.2', '01.2.3', '1.2.3-Beta', 'v1.2.3', '1.2.3.0') {
            Check "the version '$bad' is refused" {
                New-Payload $bad 'stable' $dist 'x' 100 30 'TasinaTech/dentalmacros-releases' $now
            } 'is not a version'
        }

        Check 'a new key is never saved in the Windows key store' {
            if (-not $key.IsEphemeral) { throw 'the key was saved' }
        }

        if ([System.Security.Cryptography.ECDsa].GetMethod('ExportPkcs8PrivateKey')) {
            Check 'a P-256 key saved by another tool (OpenSSL, .NET) signs' {
                $other = [System.Security.Cryptography.ECDsa]::Create(
                    [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
                $k = Import-PrivateKey ([Convert]::ToBase64String($other.ExportPkcs8PrivateKey()))
                $hex = Get-PublicHex $k
                $env = New-Envelope $Utf8.GetBytes('{}') $k 'other-1'
                $null = Open-Envelope $env @{ 'other-1' = $hex }
                $want = ConvertTo-Hex ($other.ExportSubjectPublicKeyInfo()[-64..-1])
                if ($hex -ne $want) { throw 'the public key changed' }
            }
        }

        Check 'versions compare the way the app compares them' {
            $cases = @(
                @('1.0.0', '1.0.0-beta', 1), @('1.0.0-beta.10', '1.0.0-beta.2', 1),
                @('1.2.0', '1.1.9', 1), @('1.0.0.1', '1.0.0', 1), @('1.0.0', '1.0.0', 0),
                @('1.0.0-beta', '1.0.0-beta.1', -1), @('1.0.0-alpha', '1.0.0-beta', -1),
                @('0.9.10', '0.9.9', 1))
            foreach ($c in $cases) {
                $got = Compare-AppVersion $c[0] $c[1]
                if ($got -ne $c[2]) { throw "$($c[0]) vs $($c[1]): $got, expected $($c[2])" }
                if ((Compare-AppVersion $c[1] $c[0]) -ne -$c[2]) { throw "$($c[1]) vs $($c[0]) is not the reverse" }
            }
        }

        Check 'the keys built into the app can be read' {
            $k = Read-AppKeys
            foreach ($v in $k.Values) { $null = Import-PublicKey $v }
        }
    } finally {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    }

    if ($script:failures) {
        Write-Host "Update manifest self-test: $script:failures of $script:count FAILED." -ForegroundColor Red
        exit 1
    }
    Write-Host "Update manifest self-test: all $script:count passed."
}

# --- main -------------------------------------------------------------------

switch ($PSCmdlet.ParameterSetName) {
    'SelfTest' { Invoke-SelfTest }

    'NewKey' {
        if (Test-Path -LiteralPath $OutFile) { throw "$OutFile already exists." }
        $key = New-SigningKey
        $pk8 = [Convert]::ToBase64String($key.Export($KeyFormat::Pkcs8PrivateBlob))
        [System.IO.File]::WriteAllText($OutFile, $pk8, $Utf8)
        Write-Host "Private key written to $OutFile. Store it offline and in the UPDATE_SIGNING_KEY secret, then delete this copy."
        Write-Host 'Add this line to kUpdateKeys in src\update_keys.h:'
        Write-Output "    {`"$KeyId`", `"$(Get-PublicHex $key)`"},"
    }

    'Create' {
        $keys = Read-AppKeys
        if ($Current -and (Test-Path -LiteralPath $Current)) {
            $now = Get-Summary (Open-Envelope ([System.IO.File]::ReadAllText($Current)) $keys)
            if ($now.Channel -ne $Channel) { throw "$Current is the $($now.Channel) channel, not $Channel." }
            if ((Compare-AppVersion $Version $now.Version) -lt 0) {
                throw "The $Channel channel is on $($now.Version), which is newer than $Version."
            }
            Write-Host "The $Channel channel is on $($now.Version) now."
        }
        $notes = (Get-Content -LiteralPath $NotesFile -Raw -Encoding UTF8).Trim()
        $payload = New-Payload $Version $Channel $Dist $notes $RolloutPercent $ValidDays $ReleasesRepo ([datetime]::UtcNow)
        Save-Envelope $payload (Read-SigningKey) $KeyId $keys $OutFile
        Get-Summary $payload
    }

    'Refresh' {
        $keys = Read-AppKeys
        $old = Open-Envelope ([System.IO.File]::ReadAllText($InFile)) $keys
        $payload = Update-Payload $old $ValidDays ([datetime]::UtcNow)
        Save-Envelope $payload (Read-SigningKey) $KeyId $keys $OutFile
        Get-Summary $payload
    }

    'Verify' {
        $payload = Open-Envelope ([System.IO.File]::ReadAllText($InFile)) (Read-AppKeys)
        $s = Get-Summary $payload
        if ($Channel -and $s.Channel -ne $Channel) { throw "The manifest is for channel '$($s.Channel)', not '$Channel'." }
        $s
    }
}
