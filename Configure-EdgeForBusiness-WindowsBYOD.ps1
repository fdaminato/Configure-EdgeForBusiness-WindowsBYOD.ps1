#requires -Version 7.2
<#
.SYNOPSIS
    Configures Microsoft Edge for Business Windows BYOD protection using Intune MAM
    and Microsoft Entra Conditional Access.

.DESCRIPTION
    Creates or updates:
      1. Windows App Protection Policy for Microsoft Edge (Level 2 / Enhanced)
      2. Managed Apps App Configuration Policy for Edge
      3. Conditional Access policy for browser access requiring either:
           - a compliant device, OR
           - an app protection policy
      4. Conditional Access policy blocking unsupported/unknown platforms
      5. Conditional Access policy requiring compliance for Windows desktop clients

    All Conditional Access policies are created in report-only mode by default.
    The script is idempotent by display name and uses Microsoft Graph REST endpoints.

.NOTES
    Required delegated Microsoft Graph permissions:
      - DeviceManagementApps.ReadWrite.All
      - DeviceManagementConfiguration.ReadWrite.All
      - Policy.ReadWrite.ConditionalAccess
      - Group.Read.All

    Required roles normally include:
      - Intune Administrator
      - Conditional Access Administrator or Security Administrator

    Windows MAM uses Microsoft Graph beta endpoints. Beta APIs can change.

    Script revision: 5 - corrected Conditional Access app-protection grant control and hardened CA payloads.
#>

[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$TargetGroupId,

    [Parameter()]
    [string[]]$ExcludedGroupIds = @(),

    [Parameter()]
    [string[]]$BreakGlassUserIds = @(),

    [Parameter()]
    [ValidateSet('Level1', 'Level2', 'Level3')]
    [string]$SecurityLevel = 'Level2',

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$NamePrefix = 'Windows BYOD - Edge',

    [Parameter()]
    [ValidatePattern('^https://')]
    [string]$HomepageUrl = 'https://www.office.com',

    [Parameter()]
    [string[]]$AllowedExtensionIds = @(),

    [Parameter()]
    [ValidateSet('enabled', 'disabled', 'enabledForReportingButNotEnforced')]
    [string]$ConditionalAccessState = 'enabledForReportingButNotEnforced',

    [Parameter()]
    [ValidatePattern('^10\.0\.\d+\.\d+$')]
    [string]$MinimumWindowsVersion = '10.0.22621.2506',

    [Parameter()]
    [switch]$SkipAppProtectionPolicy,

    [Parameter()]
    [switch]$SkipEdgeConfiguration,

    [Parameter()]
    [switch]$SkipConditionalAccess
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Normalize optional collection parameters. Under StrictMode, an empty pipeline can become $null,
# and accessing .Count on $null raises an error.
$ExcludedGroupIds    = @($ExcludedGroupIds)
$BreakGlassUserIds  = @($BreakGlassUserIds)
$AllowedExtensionIds = @($AllowedExtensionIds)

$GraphBeta = 'https://graph.microsoft.com/beta'
$GraphV1   = 'https://graph.microsoft.com/v1.0'
$EdgeWindowsAppId = 'com.microsoft.edge'

function Write-Step {
    param([Parameter(Mandatory)][string]$Message)
    Write-Host "`n==> $Message" -ForegroundColor Cyan
}

function Write-Success {
    param([Parameter(Mandatory)][string]$Message)
    Write-Host "[OK] $Message" -ForegroundColor Green
}

function Write-WarningMessage {
    param([Parameter(Mandatory)][string]$Message)
    Write-Host "[WARNING] $Message" -ForegroundColor Yellow
}

function ConvertTo-GraphJson {
    param([Parameter(Mandatory)][object]$InputObject)
    return ($InputObject | ConvertTo-Json -Depth 30 -Compress)
}

function Invoke-Graph {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][ValidateSet('GET','POST','PATCH','DELETE')][string]$Method,
        [Parameter(Mandatory)][string]$Uri,
        [Parameter()][object]$Body
    )

    $params = @{
        Method      = $Method
        Uri         = $Uri
        OutputType  = 'PSObject'
        ErrorAction = 'Stop'
    }

    $requestBodyJson = $null
    if ($PSBoundParameters.ContainsKey('Body')) {
        $requestBodyJson = ConvertTo-GraphJson -InputObject $Body
        $params.Body = $requestBodyJson
        $params.ContentType = 'application/json'
    }

    try {
        return Invoke-MgGraphRequest @params
    }
    catch {
        $details = $_.ErrorDetails.Message
        if ([string]::IsNullOrWhiteSpace($details)) { $details = $_.Exception.Message }

        $requestDetails = if ([string]::IsNullOrWhiteSpace($requestBodyJson)) {
            ''
        }
        else {
            "`nRequest JSON:`n$requestBodyJson"
        }

        throw "Graph request failed: $Method $Uri`n$details$requestDetails"
    }
}

function Get-AllGraphResults {
    param([Parameter(Mandatory)][string]$Uri)

    $results = [System.Collections.Generic.List[object]]::new()
    $next = $Uri
    while ($next) {
        $response = Invoke-Graph -Method GET -Uri $next

        $valueProperty = $response.PSObject.Properties['value']
        if ($null -ne $valueProperty) {
            foreach ($item in @($response.value)) {
                if ($null -ne $item) { $results.Add($item) }
            }
        }
        elseif ($null -ne $response) {
            $results.Add($response)
        }

        $nextLinkProperty = $response.PSObject.Properties['@odata.nextLink']
        $next = if ($null -ne $nextLinkProperty) { [string]$nextLinkProperty.Value } else { $null }
    }
    return $results.ToArray()
}

function Assert-GuidCollection {
    param(
        [Parameter(Mandatory)][string]$ParameterName,
        [Parameter()][string[]]$Values
    )

    foreach ($value in $Values) {
        $parsed = [guid]::Empty
        if (-not [guid]::TryParse($value, [ref]$parsed)) {
            throw "Invalid GUID in -${ParameterName}: '$value'"
        }
    }
}

function Assert-GraphObjectExists {
    param(
        [Parameter(Mandatory)][ValidateSet('groups','users')][string]$ObjectType,
        [Parameter(Mandatory)][string[]]$Ids
    )

    foreach ($id in ($Ids | Select-Object -Unique)) {
        try {
            $selectProperties = if ($ObjectType -eq 'groups') {
                'id,displayName'
            }
            else {
                'id,displayName,userPrincipalName'
            }

            # Use the format operator so PowerShell does not interpret "$id?" as a variable name.
            $uri = '{0}/{1}/{2}?$select={3}' -f $GraphV1, $ObjectType, $id, $selectProperties
            $graphObject = Invoke-Graph -Method GET -Uri $uri

            $objectLabel = if ([string]::IsNullOrWhiteSpace($graphObject.displayName)) {
                $id
            }
            else {
                "$($graphObject.displayName) [$id]"
            }
            Write-Success "Validated $($ObjectType.TrimEnd('s')): $objectLabel"
        }
        catch {
            throw "The $ObjectType object '$id' could not be read. Verify the ID and permissions. $($_.Exception.Message)"
        }
    }
}

function Get-ByDisplayName {
    param(
        [Parameter(Mandatory)][string]$CollectionUri,
        [Parameter(Mandatory)][string]$DisplayName
    )

    $escaped = $DisplayName.Replace("'", "''")
    $uri = "$($CollectionUri)?`$filter=displayName eq '$escaped'"
    $items = @(Get-AllGraphResults -Uri $uri)

    if (@($items).Count -gt 1) {
        throw "More than one object named '$DisplayName' exists at '$CollectionUri'. Remove duplicates before rerunning."
    }
    return $items | Select-Object -First 1
}

function Set-WindowsManagedAppProtection {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$DisplayName,
        [Parameter(Mandatory)][hashtable]$PolicyBody,
        [Parameter(Mandatory)][string]$AssignmentGroupId
    )

    $collectionUri = "$GraphBeta/deviceAppManagement/windowsManagedAppProtections"
    $existing = Get-ByDisplayName -CollectionUri $collectionUri -DisplayName $DisplayName

    if ($existing) {
        if ($PSCmdlet.ShouldProcess($DisplayName, 'Update Windows app protection policy')) {
            $null = Invoke-Graph -Method PATCH -Uri "$collectionUri/$($existing.id)" -Body $PolicyBody
        }
        $policyId = $existing.id
        Write-Success "Updated app protection policy: $DisplayName"
    }
    else {
        if (-not $PSCmdlet.ShouldProcess($DisplayName, 'Create Windows app protection policy')) { return $null }
        $created = Invoke-Graph -Method POST -Uri $collectionUri -Body $PolicyBody
        $policyId = $created.id
        Write-Success "Created app protection policy: $DisplayName"
    }

    $targetAppsBody = @{
        apps = @(
            @{
                '@odata.type' = '#microsoft.graph.managedMobileApp'
                mobileAppIdentifier = @{
                    '@odata.type' = '#microsoft.graph.windowsAppIdentifier'
                    windowsAppId  = $EdgeWindowsAppId
                }
            }
        )
    }

    if ($PSCmdlet.ShouldProcess($DisplayName, 'Target Microsoft Edge')) {
        $null = Invoke-Graph -Method POST -Uri "$collectionUri/$policyId/targetApps" -Body $targetAppsBody
    }

    $assignmentBody = @{
        assignments = @(
            @{
                '@odata.type' = '#microsoft.graph.targetedManagedAppPolicyAssignment'
                target = @{
                    '@odata.type' = '#microsoft.graph.groupAssignmentTarget'
                    groupId       = $AssignmentGroupId
                }
            }
        )
    }

    if ($PSCmdlet.ShouldProcess($DisplayName, "Assign to group $AssignmentGroupId")) {
        $null = Invoke-Graph -Method POST -Uri "$collectionUri/$policyId/assign" -Body $assignmentBody
    }

    Write-Success "Targeted Edge and assigned app protection policy to group $AssignmentGroupId"
    return $policyId
}

function Set-TargetedManagedAppConfiguration {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$DisplayName,
        [Parameter(Mandatory)][hashtable]$ConfigurationBody,
        [Parameter(Mandatory)][string]$AssignmentGroupId
    )

    $collectionUri = "$GraphBeta/deviceAppManagement/targetedManagedAppConfigurations"
    $existing = Get-ByDisplayName -CollectionUri $collectionUri -DisplayName $DisplayName

    if ($existing) {
        if ($PSCmdlet.ShouldProcess($DisplayName, 'Update Edge managed-app configuration')) {
            $null = Invoke-Graph -Method PATCH -Uri "$collectionUri/$($existing.id)" -Body $ConfigurationBody
        }
        $configId = $existing.id
        Write-Success "Updated Edge configuration policy: $DisplayName"
    }
    else {
        if (-not $PSCmdlet.ShouldProcess($DisplayName, 'Create Edge managed-app configuration')) { return $null }
        $created = Invoke-Graph -Method POST -Uri $collectionUri -Body $ConfigurationBody
        $configId = $created.id
        Write-Success "Created Edge configuration policy: $DisplayName"
    }

    $targetAppsBody = @{
        apps = @(
            @{
                '@odata.type' = '#microsoft.graph.managedMobileApp'
                mobileAppIdentifier = @{
                    '@odata.type' = '#microsoft.graph.windowsAppIdentifier'
                    windowsAppId  = $EdgeWindowsAppId
                }
            }
        )
    }

    if ($PSCmdlet.ShouldProcess($DisplayName, 'Target Microsoft Edge')) {
        $null = Invoke-Graph -Method POST -Uri "$collectionUri/$configId/targetApps" -Body $targetAppsBody
    }

    $assignmentBody = @{
        assignments = @(
            @{
                '@odata.type' = '#microsoft.graph.targetedManagedAppPolicyAssignment'
                target = @{
                    '@odata.type' = '#microsoft.graph.groupAssignmentTarget'
                    groupId       = $AssignmentGroupId
                }
            }
        )
    }

    if ($PSCmdlet.ShouldProcess($DisplayName, "Assign to group $AssignmentGroupId")) {
        $null = Invoke-Graph -Method POST -Uri "$collectionUri/$configId/assign" -Body $assignmentBody
    }

    Write-Success "Targeted Edge and assigned configuration policy to group $AssignmentGroupId"
    return $configId
}

function Set-ConditionalAccessPolicy {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$DisplayName,
        [Parameter(Mandatory)][hashtable]$PolicyBody
    )

    $collectionUri = "$GraphV1/identity/conditionalAccess/policies"
    $existing = Get-ByDisplayName -CollectionUri $collectionUri -DisplayName $DisplayName

    if ($existing) {
        if ($PSCmdlet.ShouldProcess($DisplayName, 'Update Conditional Access policy')) {
            $null = Invoke-Graph -Method PATCH -Uri "$collectionUri/$($existing.id)" -Body $PolicyBody
        }
        Write-Success "Updated Conditional Access policy: $DisplayName"
        return $existing.id
    }

    if (-not $PSCmdlet.ShouldProcess($DisplayName, 'Create Conditional Access policy')) { return $null }
    $created = Invoke-Graph -Method POST -Uri $collectionUri -Body $PolicyBody
    Write-Success "Created Conditional Access policy: $DisplayName"
    return $created.id
}

# Validate IDs before authentication side effects.
Assert-GuidCollection -ParameterName 'TargetGroupId' -Values @($TargetGroupId)
Assert-GuidCollection -ParameterName 'ExcludedGroupIds' -Values $ExcludedGroupIds
Assert-GuidCollection -ParameterName 'BreakGlassUserIds' -Values $BreakGlassUserIds

Write-Step 'Checking Microsoft Graph PowerShell authentication module'
if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
    Write-Host 'Installing Microsoft.Graph.Authentication for the current user...' -ForegroundColor Yellow
    Install-Module Microsoft.Graph.Authentication -Scope CurrentUser -Repository PSGallery -Force -AllowClobber
}
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop

$requiredScopes = @(
    'DeviceManagementApps.ReadWrite.All',
    'DeviceManagementConfiguration.ReadWrite.All',
    'Policy.ReadWrite.ConditionalAccess',
    'Group.Read.All'
)
if (@($BreakGlassUserIds).Count -gt 0) { $requiredScopes += 'User.Read.All' }

$context = Get-MgContext
$missingScopes = @()
if ($context) {
    $missingScopes = @($requiredScopes | Where-Object { $_ -notin @($context.Scopes) })
}

if (-not $context -or @($missingScopes).Count -gt 0) {
    if ($context) {
        Write-WarningMessage "Reconnecting because required scopes are missing: $($missingScopes -join ', ')"
        Disconnect-MgGraph | Out-Null
    }
    Connect-MgGraph -Scopes $requiredScopes -NoWelcome
}

$context = Get-MgContext
if (-not $context) { throw 'Microsoft Graph authentication failed.' }
Write-Success "Connected to tenant $($context.TenantId) as $($context.Account)"

Write-Step 'Validating target and exclusion objects'
Assert-GraphObjectExists -ObjectType groups -Ids (@($TargetGroupId) + $ExcludedGroupIds)
if (@($BreakGlassUserIds).Count -gt 0) {
    Assert-GraphObjectExists -ObjectType users -Ids $BreakGlassUserIds
}
Write-Success 'All supplied groups and users are readable'

$policyNames = [ordered]@{
    AppProtection      = "$NamePrefix - MAM Protection - $SecurityLevel"
    EdgeConfiguration  = "$NamePrefix - Managed App Configuration"
    BrowserAccess      = "$NamePrefix - CA - Browser - APP or Compliant"
    UnsupportedPlatform= "$NamePrefix - CA - Block Unsupported Platforms"
    DesktopClients     = "$NamePrefix - CA - Desktop Clients Require Compliance"
}

# Security-level presets based on Microsoft Windows MAM protection levels.
$levelSettings = switch ($SecurityLevel) {
    'Level1' {
        @{
            printBlocked                            = $false
            allowedInboundDataTransferSources       = 'allApps'
            allowedOutboundDataTransferDestinations = 'allApps'
            allowedOutboundClipboardSharingLevel    = 'anyDestinationAnySource'
            maximumAllowedDeviceThreatLevel          = 'low'
            periodOfflineBeforeAccessCheck           = 'P7D'
            periodOfflineBeforeWipeIsEnforced        = 'P90D'
            minimumRequiredOsVersion                 = $null
            appActionIfUnableToAuthenticateUser       = 'block'
        }
    }
    'Level2' {
        @{
            printBlocked                            = $false
            allowedInboundDataTransferSources       = 'none'
            allowedOutboundDataTransferDestinations = 'none'
            allowedOutboundClipboardSharingLevel    = 'none'
            maximumAllowedDeviceThreatLevel          = 'medium'
            periodOfflineBeforeAccessCheck           = 'P1D'
            periodOfflineBeforeWipeIsEnforced        = 'P30D'
            minimumRequiredOsVersion                 = $MinimumWindowsVersion
            appActionIfUnableToAuthenticateUser       = 'block'
        }
    }
    'Level3' {
        @{
            printBlocked                            = $true
            allowedInboundDataTransferSources       = 'none'
            allowedOutboundDataTransferDestinations = 'none'
            allowedOutboundClipboardSharingLevel    = 'none'
            maximumAllowedDeviceThreatLevel          = 'low'
            periodOfflineBeforeAccessCheck           = 'PT12H'
            periodOfflineBeforeWipeIsEnforced        = 'P7D'
            minimumRequiredOsVersion                 = $MinimumWindowsVersion
            appActionIfUnableToAuthenticateUser       = 'wipe'
        }
    }
}

if (-not $SkipAppProtectionPolicy) {
    Write-Step "Configuring Windows Edge app protection policy ($SecurityLevel)"

    $appProtectionBody = @{
        '@odata.type'                          = '#microsoft.graph.windowsManagedAppProtection'
        displayName                            = $policyNames.AppProtection
        description                            = "Windows BYOD Edge MAM protection. Security preset: $SecurityLevel. Created by Configure-EdgeForBusiness-WindowsBYOD.ps1."
        roleScopeTagIds                        = @('0')
        printBlocked                           = $levelSettings.printBlocked
        allowedInboundDataTransferSources      = $levelSettings.allowedInboundDataTransferSources
        allowedOutboundClipboardSharingLevel   = $levelSettings.allowedOutboundClipboardSharingLevel
        allowedOutboundDataTransferDestinations= $levelSettings.allowedOutboundDataTransferDestinations
        appActionIfUnableToAuthenticateUser     = $levelSettings.appActionIfUnableToAuthenticateUser
        maximumAllowedDeviceThreatLevel         = $levelSettings.maximumAllowedDeviceThreatLevel
        mobileThreatDefenseRemediationAction    = 'block'
        periodOfflineBeforeWipeIsEnforced       = $levelSettings.periodOfflineBeforeWipeIsEnforced
        periodOfflineBeforeAccessCheck          = $levelSettings.periodOfflineBeforeAccessCheck
    }
    if ($levelSettings.minimumRequiredOsVersion) {
        $appProtectionBody.minimumRequiredOsVersion = $levelSettings.minimumRequiredOsVersion
    }

    $null = Set-WindowsManagedAppProtection `
        -DisplayName $policyNames.AppProtection `
        -PolicyBody $appProtectionBody `
        -AssignmentGroupId $TargetGroupId
}

if (-not $SkipEdgeConfiguration) {
    Write-Step 'Configuring Edge through the Managed Apps channel'

    $customSettings = [System.Collections.Generic.List[hashtable]]::new()
    $customSettings.Add(@{ '@odata.type' = 'microsoft.graph.keyValuePair'; name = 'HomepageLocation'; value = $HomepageUrl })
    $customSettings.Add(@{ '@odata.type' = 'microsoft.graph.keyValuePair'; name = 'ShowHomeButton'; value = 'true' })
    $customSettings.Add(@{ '@odata.type' = 'microsoft.graph.keyValuePair'; name = 'ExtensionInstallBlocklist'; value = '["*"]' })

    if (@($AllowedExtensionIds).Count -gt 0) {
        $allowListJson = $AllowedExtensionIds | ConvertTo-Json -Compress
        $customSettings.Add(@{ '@odata.type' = 'microsoft.graph.keyValuePair'; name = 'ExtensionInstallAllowlist'; value = $allowListJson })
    }

    $edgeConfigurationBody = @{
        '@odata.type' = '#microsoft.graph.targetedManagedAppConfiguration'
        displayName   = $policyNames.EdgeConfiguration
        description   = 'Edge for Business settings delivered through Intune Managed Apps for unmanaged Windows BYOD devices.'
        roleScopeTagIds = @('0')
        customSettings = $customSettings.ToArray()
    }

    $null = Set-TargetedManagedAppConfiguration `
        -DisplayName $policyNames.EdgeConfiguration `
        -ConfigurationBody $edgeConfigurationBody `
        -AssignmentGroupId $TargetGroupId
}

if (-not $SkipConditionalAccess) {
    Write-Step 'Configuring Conditional Access policies'

    $includeGroups = @($TargetGroupId)
    $excludeGroups = @($ExcludedGroupIds | Select-Object -Unique)
    $excludeUsers  = @($BreakGlassUserIds | Select-Object -Unique)

    # Build the user assignment object without empty exclusion collections.
    # This keeps the JSON compact and avoids tenant/API-specific schema validation issues.
    $caUsers = @{
        includeGroups = $includeGroups
    }
    if (@($excludeGroups).Count -gt 0) { $caUsers.excludeGroups = $excludeGroups }
    if (@($excludeUsers).Count -gt 0)  { $caUsers.excludeUsers  = $excludeUsers }

    # Microsoft Graph names the 'Require app protection policy' grant control
    # 'compliantApplication'. 'appProtectionPolicy' is not a valid enum value.
    $appProtectionGrantControl = 'compliantApplication'

    $browserCaBody = @{
        displayName = $policyNames.BrowserAccess
        state       = $ConditionalAccessState
        conditions  = @{
            users = $caUsers
            applications = @{
                includeApplications = @('Office365')
            }
            platforms = @{
                includePlatforms = @('windows')
            }
            clientAppTypes = @('browser')
        }
        grantControls = @{
            operator        = 'OR'
            builtInControls = @('compliantDevice', $appProtectionGrantControl)
        }
    }
    $null = Set-ConditionalAccessPolicy -DisplayName $policyNames.BrowserAccess -PolicyBody $browserCaBody

    $unsupportedPlatformsCaBody = @{
        displayName = $policyNames.UnsupportedPlatform
        state       = $ConditionalAccessState
        conditions  = @{
            users = $caUsers
            applications = @{
                includeApplications = @('Office365')
            }
            platforms = @{
                includePlatforms = @('all')
                excludePlatforms = @('windows', 'iOS', 'android')
            }
            clientAppTypes = @('all')
        }
        grantControls = @{
            operator        = 'OR'
            builtInControls = @('block')
        }
    }
    $null = Set-ConditionalAccessPolicy -DisplayName $policyNames.UnsupportedPlatform -PolicyBody $unsupportedPlatformsCaBody

    $desktopCaBody = @{
        displayName = $policyNames.DesktopClients
        state       = $ConditionalAccessState
        conditions  = @{
            users = $caUsers
            applications = @{
                includeApplications = @('Office365')
            }
            platforms = @{
                includePlatforms = @('windows')
            }
            clientAppTypes = @('mobileAppsAndDesktopClients')
        }
        grantControls = @{
            operator        = 'OR'
            builtInControls = @('compliantDevice')
        }
    }
    $null = Set-ConditionalAccessPolicy -DisplayName $policyNames.DesktopClients -PolicyBody $desktopCaBody
}

Write-Step 'Configuration summary'
[pscustomobject]@{
    TenantId                    = $context.TenantId
    TargetGroupId               = $TargetGroupId
    SecurityLevel               = $SecurityLevel
    AppProtectionPolicy         = if ($SkipAppProtectionPolicy) { 'Skipped' } else { $policyNames.AppProtection }
    EdgeConfigurationPolicy     = if ($SkipEdgeConfiguration) { 'Skipped' } else { $policyNames.EdgeConfiguration }
    ConditionalAccessState      = if ($SkipConditionalAccess) { 'Skipped' } else { $ConditionalAccessState }
    BrowserCAPolicy             = if ($SkipConditionalAccess) { 'Skipped' } else { $policyNames.BrowserAccess }
    UnsupportedPlatformsCAPolicy= if ($SkipConditionalAccess) { 'Skipped' } else { $policyNames.UnsupportedPlatform }
    DesktopClientsCAPolicy      = if ($SkipConditionalAccess) { 'Skipped' } else { $policyNames.DesktopClients }
} | Format-List

if (-not $SkipConditionalAccess -and $ConditionalAccessState -eq 'enabledForReportingButNotEnforced') {
    Write-WarningMessage 'Conditional Access policies are in report-only mode. Review sign-in logs and policy impact before enabling them.'
}

Write-Success 'Windows BYOD Edge for Business configuration completed.'