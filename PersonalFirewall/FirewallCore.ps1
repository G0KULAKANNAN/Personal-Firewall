function Check-AdministratorPrivileges {
    $currentIdentity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principalObj = New-Object System.Security.Principal.WindowsPrincipal($currentIdentity)
    return $principalObj.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function New-PersonalOutboundBlockRule {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory = $true)]
        [string]$ApplicationPath,

        [Parameter(Mandatory = $false)]
        [string]$RuleName = "Personal Firewall - Block Test",

        [Parameter(Mandatory = $false)]
        [string]$Profile = "Any"
    )

    if (-not (Check-AdministratorPrivileges)) {
        Write-Error "Administrator privileges required to manage Windows Firewall rules."
        return $null
    }

    if (-not $RuleName.StartsWith("Personal Firewall -")) {
        $RuleName = "Personal Firewall - $RuleName"
    }

    if (-not (Test-Path -Path $ApplicationPath -PathType Leaf)) {
        Write-Error "Target executable path does not exist: '$ApplicationPath'"
        return $null
    }

    $resolvedPath = (Resolve-Path -Path $ApplicationPath).Path

    Write-Host "Configuring outbound rule '$RuleName' for: $resolvedPath" -ForegroundColor Cyan

    try {
        $newRule = New-NetFirewallRule `
            -DisplayName $RuleName `
            -Name $RuleName `
            -Direction Outbound `
            -Action Block `
            -Program $resolvedPath `
            -Profile $Profile `
            -Enabled True `
            -ErrorAction Stop

        $createdRule = Get-NetFirewallRule -Name $RuleName -ErrorAction SilentlyContinue
        $appFilter = Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $createdRule -ErrorAction SilentlyContinue

        if ($createdRule) {
            Write-Host "Outbound rule successfully created and verified!" -ForegroundColor Green

            $result = [PSCustomObject]@{
                "Name"      = $createdRule.DisplayName
                "Enabled"   = $createdRule.Enabled
                "Direction" = $createdRule.Direction
                "Action"    = $createdRule.Action
                "Program"   = $appFilter.Program
                "Profile"   = $createdRule.Profile
            }

            return $result
        } else {
            Write-Error "Rule creation command completed, but verification failed."
            return $null
        }
    }
    catch {
        Write-Error "Failed to create firewall rule: $_"
        return $null
    }
}
