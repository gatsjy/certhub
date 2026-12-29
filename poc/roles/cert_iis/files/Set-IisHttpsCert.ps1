# IIS 사이트의 모든 https 바인딩을 지정한 인증서 지문으로 교체한다.
# 교체 전 지문 목록을 결과로 돌려준다 (복구에 사용).
# 주의: PoC에서 동작 확인 전인 코드다.
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $SiteName,
    [Parameter(Mandatory)] [string] $Thumbprint,
    [string] $StoreName = 'My'
)

$ErrorActionPreference = 'Stop'
Import-Module IISAdministration

$Thumbprint = ($Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpper()

if (-not (Test-Path "Cert:\LocalMachine\$StoreName\$Thumbprint")) {
    throw "인증서 저장소 LocalMachine\$StoreName 에 지문 $Thumbprint 이(가) 없다"
}

$newHash = [byte[]] $(for ($i = 0; $i -lt $Thumbprint.Length; $i += 2) {
    [Convert]::ToByte($Thumbprint.Substring($i, 2), 16)
})

$manager = Get-IISServerManager
$site = $manager.Sites[$SiteName]
if ($null -eq $site) {
    throw "IIS 사이트를 찾을 수 없다: $SiteName"
}

$httpsBindings = @($site.Bindings | Where-Object { $_.Protocol -eq 'https' })
if ($httpsBindings.Count -eq 0) {
    throw "사이트 $SiteName 에 https 바인딩이 없다. 최초 바인딩은 수동으로 만들어야 한다."
}

$previous = @()
$changed = $false

foreach ($binding in $httpsBindings) {
    $oldThumb = ''
    if ($binding.CertificateHash) {
        $oldThumb = ($binding.CertificateHash | ForEach-Object { $_.ToString('X2') }) -join ''
    }
    $previous += [ordered]@{
        binding    = $binding.BindingInformation
        thumbprint = $oldThumb
    }
    if ($oldThumb -ne $Thumbprint) {
        $binding.CertificateHash = $newHash
        $binding.CertificateStoreName = $StoreName
        $changed = $true
    }
}

if ($changed) {
    $manager.CommitChanges()
}

$Ansible.Changed = $changed
$Ansible.Result = @{ previous = $previous }
