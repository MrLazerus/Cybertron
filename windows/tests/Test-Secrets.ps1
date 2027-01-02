<#
.SYNOPSIS
    Checks how Start-Cybertron.ps1 keeps the key of the stored secrets (DPAPI)
    and hands it over, and that Install-Cybertron.ps1 removes only the key of
    the distribution that is gone.
.DESCRIPTION
    Runs on any Windows with PowerShell 5.1, needs no WSL and writes only below
    %TEMP%. wsl.exe is simulated. The keys are made for the test and deleted.
#>
$ErrorActionPreference = 'Stop'
$windowsDir = Split-Path -Parent $PSScriptRoot
$script:failed = 0
$script:passed = 0

function Check([string]$Name, $Actual, $Expected) {
    if (($Actual -join '|') -ceq ($Expected -join '|')) { $script:passed++ }
    else {
        $script:failed++
        # Never the values: one of them could be a key.
        Write-Host "FAIL $Name"
    }
}

. (Join-Path $windowsDir 'Start-Cybertron.ps1')
$AppDir = Join-Path $env:TEMP ('cybertron-secrets-' + [Guid]::NewGuid().ToString('N'))

# The simulated grid.
$script:status = ''
$script:statusCode = 0
$script:sent = @()
$script:sendCode = 0
function Invoke-Captured([string]$Exe, [string[]]$Arguments) {
    return [pscustomobject]@{ Code = $script:statusCode; Lines = @('a line from somewhere else', $script:status) }
}
function Send-ToWsl([string]$Arguments, [string]$Text) {
    $script:sent += , @($Arguments, $Text)
    return $script:sendCode
}
function Get-KeyFiles { return @(Get-ChildItem -LiteralPath $AppDir -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) }

try {
    $known = -join (0..31 | ForEach-Object { '{0:x2}' -f $_ })
    Check 'the key id is the one of the server' (Get-SecretsKeyId $known) 'd1528c4eb75913e8'
    Check 'hex there and back' (ConvertTo-HexText (ConvertFrom-HexText $known)) $known

    $config = [pscustomobject]@{ mode = 'ssh'; distro = 'Cybertron' }
    Check 'VM mode: nothing to do' (Send-SecretsKey $config) ''
    $config.mode = 'wsl'
    $script:statusCode = 2
    Check 'an older grid: nothing to do' (Send-SecretsKey $config) ''
    $script:statusCode = 0
    $script:status = '{"ok": true, "store": "host", "key_id": "d1528c4eb75913e8", "host": true}'
    Check 'the grid has it already' (Send-SecretsKey $config) ''
    Check 'nothing was made or sent until now' @($script:sent.Count, @(Get-KeyFiles).Count) @(0, 0)

    # the first time
    $script:status = '{"ok": true, "store": "local", "key_id": "d1528c4eb75913e8", "host": false}'
    Check 'first start' (Send-SecretsKey $config) ''
    $key = $script:sent[0][1]
    $id = Get-SecretsKeyId $key
    Check 'a key of 32 bytes went to stdin' ($key -cmatch '^[0-9a-f]{64}$') $true
    Check 'and not into the arguments' $script:sent[0][0].Contains($key) $false
    Check 'one file, named after the key id' (Get-KeyFiles) "secrets-Cybertron-$id.key"
    $path = Join-Path $AppDir "secrets-Cybertron-$id.key"
    $bytes = [IO.File]::ReadAllBytes($path)
    $inFile = (ConvertTo-HexText $bytes) + [Text.Encoding]::ASCII.GetString($bytes)
    Check 'the file does not have the key in it' $inFile.Contains($key) $false
    Check 'Windows decrypts it' ((Read-SecretsKey $path) -ceq $key) $true

    # the next starts
    Check 'second start' (Send-SecretsKey $config) ''
    Check 'the same key' ($script:sent[1][1] -ceq $key) $true
    $script:status = '{"ok": true, "store": "host", "key_id": "' + $id + '", "host": false}'
    Check 'after the grid has adopted it' (Send-SecretsKey $config) ''
    Check 'still the same key' ($script:sent[2][1] -ceq $key) $true
    $config.distro = 'Renamed'
    Check 'a renamed distribution finds it by its id' (Send-SecretsKey $config) ''
    Check 'the same key again' ($script:sent[3][1] -ceq $key) $true
    $config.distro = 'Cybertron'

    # what goes wrong never makes another key
    $script:status = '{"ok": true, "store": "host", "key_id": "0123456789abcdef", "host": false}'
    Check 'the key of the grid is not here' ((Send-SecretsKey $config) -like '*not on this PC*Nothing was changed*') $true
    [IO.File]::WriteAllBytes((Join-Path $AppDir 'secrets-Cybertron-0123456789abcdef.key'), [byte[]](1..40))
    Check 'a damaged file' ((Send-SecretsKey $config) -like '*did not decrypt*Nothing was changed*') $true
    Copy-Item -LiteralPath $path -Destination (Join-Path $AppDir 'secrets-Cybertron-0123456789abcdef.key') -Force
    Check 'a file with another key than its name says' ((Send-SecretsKey $config) -like '*did not decrypt*') $true
    $script:status = '{"ok": true, "store": "unknown", "key_id": "", "host": false}'
    Check 'a damaged record' ((Send-SecretsKey $config) -like '*damaged*') $true
    Check 'nothing was sent in these cases' $script:sent.Count 4
    Check 'and no key was made' (@(Get-KeyFiles).Count) 2
    $script:status = '{"ok": true, "store": "host", "key_id": "' + $id + '", "host": false}'
    $script:sendCode = 1
    Check 'the grid refuses it' ((Send-SecretsKey $config) -like '*did not take the key*') $true

    # Two starts at the same moment: the other one was faster, and its key is kept.
    $config.distro = 'Twice'
    Copy-Item -LiteralPath $path -Destination (Join-Path $AppDir "secrets-Other-$id.key")
    $script:status = '{"ok": true, "store": "local", "key_id": null, "host": false, "host_id": "' + $id + '"}'
    Check 'the slower one says nothing' (Send-SecretsKey $config) ''
    Check 'and removes the key it has made' (@(Get-KeyFiles | Where-Object { $_ -like 'secrets-Twice-*' }).Count) 0
    Check 'but not the other one' (Test-Path -LiteralPath $path) $true
    Remove-Item -LiteralPath (Join-Path $AppDir "secrets-Other-$id.key")
    $script:sendCode = 0

    # A file that Windows does not decrypt any more, while the grid still has its own key.
    $before = $script:sent.Count
    [IO.File]::WriteAllBytes((Join-Path $AppDir 'secrets-Broken-0123456789abcdef.key'), [byte[]](1..40))
    $config.distro = 'Broken'
    Check 'a key that cannot be decrypted: another one is made' (Send-SecretsKey $config) ''
    Check 'and sent' $script:sent.Count ($before + 1)
    Check 'the next start' (Send-SecretsKey $config) ''
    Check 'uses the same one' ($script:sent[$before][1] -ceq $script:sent[$before + 1][1]) $true
    Check 'the old file is still there' (@(Get-KeyFiles | Where-Object { $_ -like 'secrets-Broken-*' }).Count) 2
    Get-KeyFiles | Where-Object { $_ -like 'secrets-Broken-*' } | ForEach-Object { Remove-Item -LiteralPath (Join-Path $AppDir $_) }
    $config.distro = 'Cybertron'

    # A key that was handed over and is not recorded yet.
    $before = $script:sent.Count
    $files = @(Get-KeyFiles).Count
    $script:status = '{"ok": true, "store": "none", "key_id": null, "pending_id": "' + $id + '", "host": false, "replaceable": false}'
    Check 'a key that is not recorded yet' (Send-SecretsKey $config) ''
    Check 'is handed over again' ($script:sent[$before][1] -ceq $key) $true
    $script:status = '{"ok": true, "store": "none", "key_id": null, "pending_id": "fedcba9876543210", "host": false, "local": true, "replaceable": false}'
    Check 'one that is not here' ((Send-SecretsKey $config) -like '*not on this PC*No other key was made*') $true
    Check 'nothing was sent and no key was made' @($script:sent.Count, @(Get-KeyFiles).Count) @(($before + 1), $files)
    $script:status = '{"ok": true, "store": "local", "key_id": null, "pending_id": "fedcba9876543210", "host": false, "local": true, "replaceable": true}'
    Check 'while another one can take its place' (Send-SecretsKey $config) ''
    Check 'another one is sent' $script:sent.Count ($before + 2)

    # removing Cybertron
    . (Join-Path $windowsDir 'Install-Cybertron.ps1')
    $AppDir = Split-Path -Parent $path
    [IO.File]::WriteAllBytes((Join-Path $AppDir 'secrets-Cybertron-2-0123456789abcdef.key'), [byte[]](1..40))
    [IO.File]::WriteAllBytes((Join-Path $AppDir 'config.json'), [byte[]](1..4))
    Remove-SecretsKeys 'Cybertron'
    Check 'only the keys of this distribution are removed' (@(Get-KeyFiles | Sort-Object)) @('config.json', 'secrets-Cybertron-2-0123456789abcdef.key')
}
finally {
    Remove-Item -LiteralPath $AppDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "$script:passed passed, $script:failed failed"
if ($script:failed -gt 0) { exit 1 }
exit 0
