# Batch 3b: the Entra heavies. These tests pin the targeting semantics that fail silently -
# keep-current versus all_users, unconfigured-method skips, default-profile-only grading, and
# additive include management.

BeforeAll {
    $script:RepoRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    function New-GraphBulkRequest { param($tenantid, $Requests, $asapp, $Version, $scope) }
    . (Join-Path $script:RepoRoot 'Modules/CIPPBaselines/Public/Helpers/Resolve-CIPPBaselineDirectoryReference.ps1')
    $Baselines = Join-Path $script:RepoRoot 'Modules/CIPPBaselines/Public'

    function New-CIPPDbRequest { param($TenantFilter, $Type) }
    function Write-LogMessage { param($API, $tenant, $message, $Sev, $LogData) }
    function Get-CIPPDbItem { param($TenantFilter, $Type, [switch]$CountsOnly) }
    function New-GraphGetRequest { param($uri, $tenantid, $AsApp) }
    function Get-Tenants { param($TenantFilter) }
    function New-GraphPostRequest { param($uri, $tenantid, $type, $body, $AsApp, $ContentType, $scope) }
    function Set-CIPPRegistrationCampaign { param($Tenant, $State, $TargetedAuthenticationMethod, $SnoozeDurationInDays, $EnforceRegistrationAfterAllowedSnoozes, $IncludeTargets, $ExcludeTargets, $APIName) }
    function Set-CIPPAuthenticationPolicy { param($Tenant, $APIName, $AuthenticationMethodId, [bool]$Enabled, $GroupIds, $MicrosoftAuthenticatorSoftwareOathEnabled, $MicrosoftAuthenticatorDisplayAppInfo, $MicrosoftAuthenticatorDisplayLocation, $MicrosoftAuthenticatorCompanionApp, $TAPisUsableOnce, $TAPDefaultLifeTime, $TAPMinimumLifetime, $TAPMaximumLifetime, $TAPDefaultLength, $QRCodeLifetimeInDays, $QRCodePinLength, $EmailAllowExternalIdToUseEmailOtp, $ExcludeGroupIds, $PasswordAllowChangeAfterSecureSignIn, $FIDO2SelfServiceRegistration, $VoiceIsOfficePhoneAllowed, $SmsIsUsableForSignIn) }

    . (Join-Path $script:RepoRoot 'Modules/CIPPCore/Public/Get-CIPPIntuneCompareExclusions.ps1')
    . (Join-Path $script:RepoRoot 'Modules/CIPPCore/Public/Compare-CIPPIntuneObject.ps1')
    . (Join-Path $Baselines 'Helpers/Get-CIPPBaselineCommand.ps1')
    . (Join-Path $Baselines 'Helpers/Get-CIPPBaselineCacheRows.ps1')
    . (Join-Path $Baselines 'Helpers/Test-CIPPBaselineCacheCollected.ps1')
    foreach ($Name in @('FIDO2PasskeyProfiles', 'CopilotLimitedMode', 'NudgeMFA', 'OauthConsent', 'DisableSelfServiceLicenses', 'AuthenticationMethods')) {
        . (Join-Path $Baselines "PrepareHooks/Get-CIPPBaseline${Name}State.ps1")
        . (Join-Path $Baselines "Executors/Invoke-CIPPBaseline${Name}.ps1")
    }

    $script:Tenant = 'contoso.onmicrosoft.com'
    function ConvertTo-Cached { param([Parameter(ValueFromPipeline = $true)]$InputObject) process { $InputObject | ConvertTo-Json -Depth 20 | ConvertFrom-Json } }
    function Get-SettingsPolicy {
        param($Value, $State = 'enabled')
        @{ authenticationMethodConfigurations = @(
                @{ id = 'Fido2'; state = $State; isSelfServiceRegistrationAllowed = $Value; isAttestationEnforced = $false; includeTargets = @(@{ id = 'all_users'; targetType = 'group' }); excludeTargets = @() }
                @{ id = 'Voice'; state = $State; isOfficePhoneAllowed = $Value; includeTargets = @(@{ id = 'all_users'; targetType = 'group' }); excludeTargets = @() }
                @{ id = 'Sms'; state = $State; includeTargets = @(@{ id = 'all_users'; targetType = 'group'; isUsableForSignIn = $Value }); excludeTargets = @() }
            ) }
    }
    function Get-Verdict {
        param($Expected, $Current)
        $Projected = [PSCustomObject]@{}
        foreach ($Key in $Expected.PSObject.Properties.Name) { $Projected | Add-Member -NotePropertyName $Key -NotePropertyValue $Current.$Key }
        @(Compare-CIPPIntuneObject -ReferenceObject $Expected -DifferenceObject $Projected | Where-Object { $_ })
    }
    Mock Get-CIPPDbItem { [PSCustomObject]@{ RowKey = 'X-Count'; DataCount = 1 } }
}

Describe 'Get-CIPPBaselineNudgeMFAState' {
    BeforeAll {
        $script:Campaign = @{ registrationEnforcement = @{ authenticationMethodsRegistrationCampaign = @{
                    state = 'enabled'; snoozeDurationInDays = 1; enforceRegistrationAfterAllowedSnoozes = $true
                    includeTargets = @(@{ id = 'g-existing'; targetType = 'group'; targetedAuthenticationMethod = 'microsoftAuthenticator' })
                    excludeTargets = @()
                } } }
    }

    It 'keeps the tenant''s current targets when the include field is blank - never resets to all_users' {
        # NudgeMFA predates the targeting fields; grading blank as all_users would flag
        # every portal-targeted deployment as drift and remediation would flatten it.
        Mock New-CIPPDbRequest { @($script:Campaign | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ state = 'enabled'; snoozeDurationInDays = 1; enforceRegistrationAfterAllowedSnoozes = $true } }
        $Prepared = Get-CIPPBaselineNudgeMFAState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Expected.includeTargetIds | Should -Be @('g-existing')
        (Get-Verdict -Expected $Prepared.Expected -Current $Prepared.Current).Count | Should -Be 0
        $Prepared.Current.campaignParams.IncludeTargets | Should -BeNullOrEmpty
    }

    It 'the literal AllUsers entry targets everyone explicitly' {
        Mock New-CIPPDbRequest {
            if ($Type -eq 'AuthenticationMethodsPolicy') { @($script:Campaign | ConvertTo-Cached) } else { @() }
        }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ state = 'enabled'; snoozeDurationInDays = 1; enforceRegistrationAfterAllowedSnoozes = $true; includeTargets = 'AllUsers' } }
        $Prepared = Get-CIPPBaselineNudgeMFAState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Expected.includeTargetIds | Should -Be @('all_users')
        (Get-Verdict -Expected $Prepared.Expected -Current $Prepared.Current).Count | Should -BeGreaterThan 0
    }

    It 'reports No Data when a configured group entry resolves to nothing' {
        Mock New-CIPPDbRequest {
            if ($Type -eq 'AuthenticationMethodsPolicy') { @($script:Campaign | ConvertTo-Cached) } else { @(@{ id = 'g1'; displayName = 'Some Other Group' } | ConvertTo-Cached) }
        }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ state = 'enabled'; snoozeDurationInDays = 1; enforceRegistrationAfterAllowedSnoozes = $true; includeTargets = 'Nonexistent Group' } }
        $Prepared = Get-CIPPBaselineNudgeMFAState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Current | Should -BeNullOrEmpty
        $Prepared.ConfigError | Should -BeTrue
        $Prepared.NoDataReason | Should -Be "no group named 'Nonexistent Group' exists in this tenant"
    }

    It 'an exact group name match excludes groups that only share its prefix' {
        Mock New-CIPPDbRequest {
            if ($Type -eq 'AuthenticationMethodsPolicy') { @($script:Campaign | ConvertTo-Cached) } else { @(@{ id = 'g1'; displayName = 'All Staff' }, @{ id = 'g2'; displayName = 'All Staff Devices' } | ConvertTo-Cached) }
        }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ state = 'enabled'; snoozeDurationInDays = 1; enforceRegistrationAfterAllowedSnoozes = $true; includeTargets = 'All Staff,' } }
        (Get-CIPPBaselineNudgeMFAState -Item $Item -TenantFilter $script:Tenant).Expected.includeTargetIds | Should -Be @('g1')
        $Item.Variables.includeTargets = 'All'
        (Get-CIPPBaselineNudgeMFAState -Item $Item -TenantFilter $script:Tenant).Expected.includeTargetIds | Should -Be @('g1', 'g2')
    }

    It 'resolves each entry of a list variable expanded to an array' {
        Mock New-CIPPDbRequest {
            if ($Type -eq 'AuthenticationMethodsPolicy') { @($script:Campaign | ConvertTo-Cached) } else { @(@{ id = 'g1'; displayName = 'Sales Execs' }, @{ id = 'g2'; displayName = 'Break Glass' } | ConvertTo-Cached) }
        }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ state = 'enabled'; excludeTargets = @('Sales Execs', 'Break Glass') } }
        $Prepared = Get-CIPPBaselineNudgeMFAState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Expected.excludeTargetIds | Should -Be @('g1', 'g2')
    }

    It 'does not grade snooze settings Microsoft forces while the campaign is Microsoft managed' {
        $Managed = @{ registrationEnforcement = @{ authenticationMethodsRegistrationCampaign = @{
                    state = 'default'; snoozeDurationInDays = 1; enforceRegistrationAfterAllowedSnoozes = $false
                    includeTargets = @(@{ id = 'all_users'; targetType = 'group'; targetedAuthenticationMethod = 'microsoftAuthenticator' })
                    excludeTargets = @()
                } } }
        Mock New-CIPPDbRequest { @($Managed | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ state = 'default'; snoozeDurationInDays = 7; enforceRegistrationAfterAllowedSnoozes = $true } }
        $Prepared = Get-CIPPBaselineNudgeMFAState -Item $Item -TenantFilter $script:Tenant
        (Get-Verdict -Expected $Prepared.Expected -Current $Prepared.Current).Count | Should -Be 0
    }
}

Describe 'Get-CIPPBaselineAuthenticationMethodsState' {
    BeforeAll {
        $script:AuthPolicy = @{ authenticationMethodConfigurations = @(
                @{ id = 'MicrosoftAuthenticator'; state = 'enabled'; isSoftwareOathEnabled = $false; includeTargets = @(@{ id = 'all_users'; targetType = 'group' }); featureSettings = @{} }
                @{ id = 'Sms'; state = 'enabled'; includeTargets = @(@{ id = 'all_users'; targetType = 'group' }) }
            ) }
    }

    It 'grades ONLY the methods the baseline configures - unmanaged methods are invisible' {
        # SMS is enabled in the tenant but unconfigured in the baseline: grading it would
        # invent an opinion the operator never expressed.
        Mock New-CIPPDbRequest { @($script:AuthPolicy | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ MicrosoftAuthenticatorEnabled = $true } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        @($Prepared.Current.methodsOutOfPolicy).Count | Should -Be 0
        (Get-Verdict -Expected $Prepared.Expected -Current $Prepared.Current).Count | Should -Be 0
    }

    It "the 'notConfigured' state skips the method exactly like an absent variable" {
        # The Enabled switches became three-state autoCompletes; Not Configured must never
        # grade or write. SMS is enabled in the tenant, so treating it as $false would drift.
        Mock New-CIPPDbRequest { @($script:AuthPolicy | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ MicrosoftAuthenticatorEnabled = $true; SMSEnabled = 'notConfigured' } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        @($Prepared.Current.methodsOutOfPolicy).Count | Should -Be 0
        @($Prepared.Current.remediationSets).Count | Should -Be 0
    }

    It 'accepts an option wrapper the pipeline did not unwrap' {
        Mock New-CIPPDbRequest { @($script:AuthPolicy | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ SMSEnabled = [PSCustomObject]@{ label = 'Disabled'; value = $false } } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Current.methodsOutOfPolicy | Should -Match 'SMS'
        $Prepared.Current.remediationSets[0].Params.Enabled | Should -BeFalse
    }

    It 'a drifted method contributes named drifts AND a remediation parameter set' {
        Mock New-CIPPDbRequest { @($script:AuthPolicy | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ SMSEnabled = $false } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Current.methodsOutOfPolicy | Should -Match 'SMS'
        @($Prepared.Current.remediationSets).Count | Should -Be 1
        $Prepared.Current.remediationSets[0].Params.AuthenticationMethodId | Should -Be 'SMS'
        $Prepared.Current.remediationSets[0].Params.Enabled | Should -BeFalse
    }

    It 'grades and remediates the exclude group on methods other than Email' {
        Mock New-CIPPDbRequest {
            if ($Type -eq 'AuthenticationMethodsPolicy') { @($script:AuthPolicy | ConvertTo-Cached) } else { @(@{ id = 'g-admins'; displayName = 'Admins' } | ConvertTo-Cached) }
        }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ SMSEnabled = $true; SMSExcludeGroup = 'Admins' } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Current.methodsOutOfPolicy | Should -Match 'SMS: excludeTargets'
        $Prepared.Current.remediationSets[0].Params.ExcludeGroupIds | Should -Be @('g-admins')
    }

    It 'excludes several comma-separated groups from one method' {
        Mock New-CIPPDbRequest {
            if ($Type -eq 'AuthenticationMethodsPolicy') { @($script:AuthPolicy | ConvertTo-Cached) } else {
                @(@{ id = 'g-admins'; displayName = 'Admins' }, @{ id = 'g-pilot'; displayName = 'CIPPTestPilot' } | ConvertTo-Cached)
            }
        }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ MicrosoftAuthenticatorEnabled = $true; MicrosoftAuthenticatorExcludeGroup = 'Admins, CIPPTestPilot' } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Current.methodsOutOfPolicy | Should -Match 'Microsoft Authenticator: excludeTargets'
        @($Prepared.Current.remediationSets[0].Params.ExcludeGroupIds | Sort-Object) | Should -Be @('g-admins', 'g-pilot')
    }

    It 'refuses to grade when the target group does not exist, so its targeting is never left unchecked' {
        $PilotPolicy = @{ authenticationMethodConfigurations = @(
                @{ id = 'Sms'; state = 'disabled'; includeTargets = @(@{ id = 'g-pilot'; targetType = 'group' }) }
            ) }
        Mock New-CIPPDbRequest {
            if ($Type -eq 'AuthenticationMethodsPolicy') { @($PilotPolicy | ConvertTo-Cached) } else { @(@{ id = 'g-pilot'; displayName = 'CIPPTestPilot' } | ConvertTo-Cached) }
        }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ SMSEnabled = $true; SMSGroup = 'CIPPTestMissing' } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Current | Should -BeNullOrEmpty
        $Prepared.ConfigError | Should -BeTrue
        $Prepared.NoDataReason | Should -Be "no group named 'CIPPTestMissing' exists in this tenant"
    }

    It 'targets the resolved group, or all users when no group is set' {
        $PilotPolicy = @{ authenticationMethodConfigurations = @(
                @{ id = 'Sms'; state = 'disabled'; includeTargets = @(@{ id = 'all_users'; targetType = 'group' }) }
                @{ id = 'Voice'; state = 'disabled'; includeTargets = @(@{ id = 'g-pilot'; targetType = 'group' }) }
            ) }
        Mock New-CIPPDbRequest {
            if ($Type -eq 'AuthenticationMethodsPolicy') { @($PilotPolicy | ConvertTo-Cached) } else { @(@{ id = 'g-pilot'; displayName = 'CIPPTestPilot' } | ConvertTo-Cached) }
        }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ SMSEnabled = $true; SMSGroup = 'CIPPTestPilot'; VoiceEnabled = $true } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        $Sets = $Prepared.Current.remediationSets
        $Sets.Where({ $_.Label -eq 'SMS' })[0].Params.GroupIds | Should -Be @('g-pilot')
        $Sets.Where({ $_.Label -eq 'Voice Call' })[0].Params.GroupIds | Should -Be @('all_users')
    }

    It 'targets every group whose name starts with the configured name, including one created since the cache was collected' {
        $PilotPolicy = @{ authenticationMethodConfigurations = @(@{ id = 'Sms'; state = 'enabled'; includeTargets = @(@{ id = 'g-mfa'; targetType = 'group' }, @{ id = 'g-mfa-pilot'; targetType = 'group' }) }) }
        Mock New-CIPPDbRequest {
            if ($Type -eq 'AuthenticationMethodsPolicy') { @($PilotPolicy | ConvertTo-Cached) } else { @(@{ id = 'g-mfa'; displayName = 'MFA' } | ConvertTo-Cached) }
        }
        Mock New-GraphBulkRequest { @{ id = $Requests[0].id; status = 200; body = (@{ value = @(@{ id = 'g-mfa'; displayName = 'MFA' }, @{ id = 'g-mfa-pilot'; displayName = 'MFA-Pilot' }) } | ConvertTo-Cached) } }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ SMSEnabled = $true; SMSGroup = 'MFA'; VoiceEnabled = $true; VoiceGroup = 'Not In Policy' } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        $Prepared.NoDataReason | Should -BeNullOrEmpty
        # The policy already targets both groups the prefix matches, so SMS is compliant and nothing is removed
        @($Prepared.Current.methodsOutOfPolicy) | Should -Not -Match '^SMS'
        @($Prepared.Current.remediationSets.Label) | Should -Not -Contain 'SMS'
        # Voice is not in the tenant's policy, so its group is never looked up or reported missing
        Should -Invoke New-GraphBulkRequest -Times 1 -Exactly -ParameterFilter { @($Requests).Count -eq 1 }
    }

    It 'writes each drifted method through the shared policy helper, compliant ones untouched' {
        Mock Set-CIPPAuthenticationPolicy { }
        $Current = [PSCustomObject]@{ remediationSets = @([PSCustomObject]@{ Label = 'SMS'; Params = @{ AuthenticationMethodId = 'SMS'; Enabled = $false } }) }
        Invoke-CIPPBaselineAuthenticationMethods -Remediate $null -TenantFilter $script:Tenant -Current $Current
        Should -Invoke Set-CIPPAuthenticationPolicy -Times 1 -Exactly -ParameterFilter { $AuthenticationMethodId -eq 'SMS' -and $Enabled -eq $false }
    }

    It 'grades blank TAP lifetimes as the defaults, never 0 - Graph refuses lifetimes under 10' {
        # '' survives ?? - blank TAP fields graded AND wrote 0, which Graph rejected live
        # ("Accesspass minimum lifetime should be greater or equal to 10").
        $TapPolicy = @{ authenticationMethodConfigurations = @(
                @{ id = 'TemporaryAccessPass'; state = 'enabled'; isUsableOnce = $true; defaultLifetimeInMinutes = 60; minimumLifetimeInMinutes = 60; maximumLifetimeInMinutes = 480; defaultLength = 8; includeTargets = @(@{ id = 'all_users'; targetType = 'group' }) }
            ) }
        Mock New-CIPPDbRequest { @($TapPolicy | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ TAPEnabled = $true; TAPDefaultLifetime = ''; TAPMinLifetime = ''; TAPMaxLifetime = ''; TAPDefaultLength = '' } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        @($Prepared.Current.methodsOutOfPolicy).Count | Should -Be 0
    }

    It 'carries the default TAP lifetimes in the remediation set when the state drifts with blank config' {
        $TapPolicy = @{ authenticationMethodConfigurations = @(
                @{ id = 'TemporaryAccessPass'; state = 'disabled'; isUsableOnce = $true; defaultLifetimeInMinutes = 60; minimumLifetimeInMinutes = 60; maximumLifetimeInMinutes = 480; defaultLength = 8; includeTargets = @(@{ id = 'all_users'; targetType = 'group' }) }
            ) }
        Mock New-CIPPDbRequest { @($TapPolicy | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ TAPEnabled = $true; TAPMinLifetime = '' } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Current.methodsOutOfPolicy | Should -Match 'state'
        $Prepared.Current.remediationSets[0].Params.TAPMinimumLifetime | Should -Be 60
        $Prepared.Current.remediationSets[0].Params.TAPDefaultLength | Should -Be 8
    }

    It 'a baseline saved before the Password variable existed never grades Password' {
        # The tenant has the setting ON; an existing baseline has no opinion about it, so the
        # result must be what it was before the variable was added - no drift, no write.
        $PasswordPolicy = @{ authenticationMethodConfigurations = @(
                @{ id = 'Sms'; state = 'enabled'; includeTargets = @(@{ id = 'all_users'; targetType = 'group' }) }
                @{ id = 'Password'; state = 'enabled'; allowPasswordChangeAfterSecureSignIn = $true }
            ) }
        Mock New-CIPPDbRequest { @($PasswordPolicy | ConvertTo-Cached) }
        foreach ($Variables in @(
                [PSCustomObject]@{ SMSEnabled = $true }
                [PSCustomObject]@{ SMSEnabled = $true; PasswordChangeAfterSecureSignIn = '' }
            )) {
            $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item ([PSCustomObject]@{ Variables = $Variables }) -TenantFilter $script:Tenant
            @($Prepared.Current.methodsOutOfPolicy).Count | Should -Be 0
            @($Prepared.Current.remediationSets).Count | Should -Be 0
        }
        # Nothing configured at all still short-circuits exactly as before.
        $Empty = Get-CIPPBaselineAuthenticationMethodsState -Item ([PSCustomObject]@{ Variables = [PSCustomObject]@{} }) -TenantFilter $script:Tenant
        $Empty.Current | Should -BeNullOrEmpty
    }

    It 'grades the Password setting alone and carries only that setting for the write' {
        # No method is configured: the Password variable on its own must still grade, and the
        # remediation set may carry neither targeting nor a state the operator never chose.
        $PasswordPolicy = @{ authenticationMethodConfigurations = @(
                @{ id = 'Password'; state = 'enabled'; allowPasswordChangeAfterSecureSignIn = $false }
            ) }
        Mock New-CIPPDbRequest { @($PasswordPolicy | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ PasswordChangeAfterSecureSignIn = 'true' } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Current.methodsOutOfPolicy | Should -Match 'Password: allowPasswordChangeAfterSecureSignIn'
        @($Prepared.Current.remediationSets).Count | Should -Be 1
        $Params = $Prepared.Current.remediationSets[0].Params
        $Params.AuthenticationMethodId | Should -Be 'Password'
        $Params.PasswordAllowChangeAfterSecureSignIn | Should -BeTrue
        $Params.Keys | Should -Not -Contain 'GroupIds'
        $Params.Keys | Should -Not -Contain 'ExcludeGroupIds'

        # Compliant when the tenant already matches; a missing preview property reads as off.
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ PasswordChangeAfterSecureSignIn = 'false' } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        @($Prepared.Current.methodsOutOfPolicy).Count | Should -Be 0
        (Get-Verdict -Expected $Prepared.Expected -Current $Prepared.Current).Count | Should -Be 0
    }

    It 'grades blank QRCodePin settings as the defaults, never 0' {
        $QrPolicy = @{ authenticationMethodConfigurations = @(
                @{ id = 'QRCodePin'; state = 'enabled'; standardQRCodeLifetimeInDays = 365; pinLength = 8; includeTargets = @(@{ id = 'all_users'; targetType = 'group' }) }
            ) }
        Mock New-CIPPDbRequest { @($QrPolicy | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ QRCodePinEnabled = $true; QRCodeLifetimeInDays = ''; QRCodePinLength = '' } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        @($Prepared.Current.methodsOutOfPolicy).Count | Should -Be 0
    }

    It 'leaves FIDO2 self-service, Voice office phone and SMS sign-in alone while they are blank (<Case>)' -ForEach @(
        @{ Case = 'absent'; Blank = @{} }
        @{ Case = 'null'; Blank = @{ FIDO2SelfServiceRegistration = $null; VoiceOfficePhoneAllowed = $null; SMSUsableForSignIn = $null } }
        @{ Case = 'empty'; Blank = @{ FIDO2SelfServiceRegistration = ''; VoiceOfficePhoneAllowed = ''; SMSUsableForSignIn = '' } }
        @{ Case = 'empty option'; Blank = @{ FIDO2SelfServiceRegistration = @{ label = ''; value = '' }; VoiceOfficePhoneAllowed = @{ label = ''; value = '' }; SMSUsableForSignIn = @{ label = ''; value = '' } } }
    ) {
        foreach ($TenantValue in $true, $false) {
            Mock New-CIPPDbRequest { @(Get-SettingsPolicy -Value $TenantValue | ConvertTo-Cached) }
            $Item = [PSCustomObject]@{ Variables = ([PSCustomObject](@{ FIDO2Enabled = $true; VoiceEnabled = $true; SMSEnabled = $true } + $Blank) | ConvertTo-Cached) }
            $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
            @($Prepared.Current.methodsOutOfPolicy).Count | Should -Be 0
            @($Prepared.Current.remediationSets).Count | Should -Be 0
        }

        # Another drift passes no value for a blank setting; FIDO2 also asks the writer to keep the current ones
        Mock New-CIPPDbRequest { @(Get-SettingsPolicy -Value $false -State 'disabled' | ConvertTo-Cached) }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        @($Prepared.Current.remediationSets).Count | Should -Be 3
        foreach ($Set in $Prepared.Current.remediationSets) {
            $Expected = @('AuthenticationMethodId', 'Enabled') + $(if ($Set.Params.AuthenticationMethodId -eq 'FIDO2') { 'FIDO2KeepCurrent' }) + 'GroupIds'
            @($Set.Params.Keys | Sort-Object) | Should -Be $Expected
            $Set.Params.GroupIds | Should -Be @('all_users')
        }
    }

    It 'grades <Variable> = <Desired> and writes only that setting on an otherwise compliant tenant' -ForEach @(
        foreach ($Desired in 'true', 'false') {
            @{ Desired = $Desired; Variable = 'FIDO2SelfServiceRegistration'; Enable = 'FIDO2Enabled'; Property = 'isSelfServiceRegistrationAllowed'; Param = 'FIDO2SelfServiceRegistration' }
            @{ Desired = $Desired; Variable = 'VoiceOfficePhoneAllowed'; Enable = 'VoiceEnabled'; Property = 'isOfficePhoneAllowed'; Param = 'VoiceIsOfficePhoneAllowed' }
            @{ Desired = $Desired; Variable = 'SMSUsableForSignIn'; Enable = 'SMSEnabled'; Property = 'isUsableForSignIn'; Param = 'SmsIsUsableForSignIn' }
        }
    ) {
        $Wanted = $Desired -eq 'true'
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ $Enable = $true; $Variable = $Desired } }

        Mock New-CIPPDbRequest { @(Get-SettingsPolicy -Value (-not $Wanted) | ConvertTo-Cached) }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        @($Prepared.Current.methodsOutOfPolicy).Count | Should -Be 1
        $Prepared.Current.methodsOutOfPolicy | Should -Match "$Property '$(-not $Wanted)'.*should be '$Wanted'"
        (Get-Verdict -Expected $Prepared.Expected -Current $Prepared.Current).Count | Should -BeGreaterThan 0
        $Params = $Prepared.Current.remediationSets[0].Params
        $Params[$Param] | Should -Be $Wanted
        # Rebuilding targets that are already right would drop what they carry, such as passkey profiles
        $Params.Keys | Should -Not -Contain 'GroupIds'

        Mock New-CIPPDbRequest { @(Get-SettingsPolicy -Value $Wanted | ConvertTo-Cached) }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        @($Prepared.Current.methodsOutOfPolicy).Count | Should -Be 0

        # The page's pickers save {label, value}
        $Item.Variables.$Variable = [PSCustomObject]@{ label = 'x'; value = $Desired }
        Mock New-CIPPDbRequest { @(Get-SettingsPolicy -Value (-not $Wanted) | ConvertTo-Cached) }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Current.remediationSets[0].Params[$Param] | Should -Be $Wanted
    }

    It 'ignores the settings of a method the baseline disables or does not manage' {
        Mock New-CIPPDbRequest { @(Get-SettingsPolicy -Value $false -State 'disabled' | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ SMSEnabled = $false; SMSUsableForSignIn = 'true'; VoiceEnabled = 'notConfigured'; VoiceOfficePhoneAllowed = 'true'; FIDO2SelfServiceRegistration = 'true' } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        @($Prepared.Current.methodsOutOfPolicy).Count | Should -Be 0
    }

    It 'reports SMS sign-in when a single target differs, or does not say' {
        $Policy = Get-SettingsPolicy -Value $false
        $Policy.authenticationMethodConfigurations[2].includeTargets = @(
            @{ id = 'all_users'; targetType = 'group'; isUsableForSignIn = $false }
            @{ id = 'g-odd'; targetType = 'group'; isUsableForSignIn = $true }
            @{ id = 'g-silent'; targetType = 'group' }
        )
        Mock New-CIPPDbRequest { @($Policy | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ SMSEnabled = $true; SMSUsableForSignIn = 'false' } }
        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item $Item -TenantFilter $script:Tenant
        @($Prepared.Current.methodsOutOfPolicy).Count | Should -Be 2
        @($Prepared.Current.methodsOutOfPolicy -match 'g-odd').Count | Should -Be 1
        @($Prepared.Current.methodsOutOfPolicy -match 'g-silent').Count | Should -Be 1
    }
}

Describe 'AuthenticationMethods baseline through the real policy writer' {
    BeforeAll {
        . (Join-Path $script:RepoRoot 'Modules/CIPPCore/Public/Set-CIPPAuthenticationPolicy.ps1')
        function Get-CippException { param($Exception) $Exception }
        function Invoke-Remediation {
            param($Variables, $Policy)
            $script:Written = [System.Collections.Generic.List[object]]::new()
            $script:Live = $Policy | ConvertTo-Cached
            Mock New-CIPPDbRequest { @($script:Live | ConvertTo-Cached) }
            Mock New-GraphGetRequest { $script:Live.authenticationMethodConfigurations.Where({ $uri -like "*/$($_.id)" })[0] | ConvertTo-Cached }
            Mock New-GraphPostRequest { $script:Written.Add(($body | ConvertFrom-Json)) }
            $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item ([PSCustomObject]@{ Variables = [PSCustomObject]$Variables }) -TenantFilter $script:Tenant
            Invoke-CIPPBaselineAuthenticationMethods -Remediate $null -TenantFilter $script:Tenant -Current $Prepared.Current
        }
    }

    It 'writes nothing to a compliant tenant while the settings are blank' {
        Invoke-Remediation -Variables @{ FIDO2Enabled = $true; VoiceEnabled = $true; SMSEnabled = $true; SMSUsableForSignIn = '' } -Policy (Get-SettingsPolicy -Value $false)
        $script:Written.Count | Should -Be 0
    }

    It 'sets SMS sign-in on the groups it targets' {
        Mock Resolve-CIPPBaselineDirectoryReference { @{ Matches = @{ Pilot = @(@{ id = 'g-pilot' }) } } }
        Invoke-Remediation -Variables @{ SMSEnabled = $true; SMSGroup = 'Pilot'; SMSUsableForSignIn = 'false' } -Policy (Get-SettingsPolicy -Value $true)
        $script:Written.Count | Should -Be 1
        $script:Written[0].includeTargets[0].id | Should -Be 'g-pilot'
        $script:Written[0].includeTargets[0].isUsableForSignIn | Should -Be $false
    }

    It 'keeps SMS sign-in <Own> on its group and leaves it off for an added one while the setting is blank' -ForEach @(
        @{ Own = $true }
        @{ Own = $false }
    ) {
        Mock Resolve-CIPPBaselineDirectoryReference { @{ Matches = @{ Pilot = @(@{ id = 'g-pilot' }); Extra = @(@{ id = 'g-extra' }) } } }
        $Policy = Get-SettingsPolicy -Value $Own
        $Policy.authenticationMethodConfigurations[2].includeTargets[0].id = 'g-pilot'
        Invoke-Remediation -Variables @{ SMSEnabled = $true; SMSGroup = 'Pilot, Extra'; SMSUsableForSignIn = '' } -Policy $Policy
        $script:Written.Count | Should -Be 1
        $script:Written[0].includeTargets.id | Should -Be @('g-pilot', 'g-extra')
        $script:Written[0].includeTargets.isUsableForSignIn | Should -Be @($Own, $false)
    }

    It 'turns FIDO2 self-service off without touching attestation or the passkey profiles of the targets' {
        $Policy = Get-SettingsPolicy -Value $true
        $Policy.authenticationMethodConfigurations[0].isAttestationEnforced = $false
        $Policy.authenticationMethodConfigurations[0].includeTargets[0].allowedPasskeyProfiles = @('p-1')
        Invoke-Remediation -Variables @{ FIDO2Enabled = $true; FIDO2SelfServiceRegistration = 'false' } -Policy $Policy
        $script:Written[0].isSelfServiceRegistrationAllowed | Should -Be $false
        $script:Written[0].isAttestationEnforced | Should -Be $false
        $script:Written[0].includeTargets[0].allowedPasskeyProfiles | Should -Be @('p-1')
    }

    It 'leaves attestation to the default passkey profile when the tenant has profiles' {
        # Graph rejects a top-level flag that disagrees with the default profile
        $Policy = Get-SettingsPolicy -Value $true
        $Fido2 = $Policy.authenticationMethodConfigurations[0]
        $Fido2.isAttestationEnforced = $true
        $Fido2.defaultPasskeyProfile = 'p-1'
        $Fido2.passkeyProfiles = @(@{ id = 'p-1'; attestationEnforcement = 'disabled'; keyRestrictions = @{ isEnforced = $false } })
        Invoke-Remediation -Variables @{ FIDO2Enabled = $true; FIDO2SelfServiceRegistration = 'false' } -Policy $Policy
        $script:Written[0].isSelfServiceRegistrationAllowed | Should -Be $false
        $script:Written[0].isAttestationEnforced | Should -Be $false
    }

    It 'turns FIDO2 on with self-service <Expected> when the setting is "<Setting>" and the tenant has <Stored>, attestation as stored' -ForEach @(
        @{ Setting = 'false'; Stored = $true; Expected = $false }
        @{ Setting = 'true'; Stored = $false; Expected = $true }
        @{ Setting = ''; Stored = $false; Expected = $false }
        @{ Setting = ''; Stored = $true; Expected = $true }
    ) {
        foreach ($Attestation in $true, $false) {
            $Policy = Get-SettingsPolicy -Value $Stored -State 'disabled'
            $Policy.authenticationMethodConfigurations[0].isAttestationEnforced = $Attestation
            Invoke-Remediation -Variables @{ FIDO2Enabled = $true; FIDO2SelfServiceRegistration = $Setting } -Policy $Policy
            $script:Written[0].state | Should -Be 'enabled'
            $script:Written[0].isSelfServiceRegistrationAllowed | Should -Be $Expected
            $script:Written[0].isAttestationEnforced | Should -Be $Attestation
        }
    }

    It 'keeps the live FIDO2 values, not the older cached ones' {
        $Policy = Get-SettingsPolicy -Value $true
        $Policy.authenticationMethodConfigurations[0].isAttestationEnforced = $true
        $script:Written = [System.Collections.Generic.List[object]]::new()
        Mock New-CIPPDbRequest { @($Policy | ConvertTo-Cached) }
        Mock Resolve-CIPPBaselineDirectoryReference { @{ Matches = @{ Pilot = @(@{ id = 'g-pilot' }) } } }
        $Live = ($Policy | ConvertTo-Cached).authenticationMethodConfigurations[0]
        $Live.isSelfServiceRegistrationAllowed = $false
        $Live.isAttestationEnforced = $false
        Mock New-GraphGetRequest { $Live }
        Mock New-GraphPostRequest { $script:Written.Add(($body | ConvertFrom-Json)) }

        $Prepared = Get-CIPPBaselineAuthenticationMethodsState -Item ([PSCustomObject]@{ Variables = [PSCustomObject]@{ FIDO2Enabled = $true; FIDO2Group = 'Pilot' } }) -TenantFilter $script:Tenant
        Invoke-CIPPBaselineAuthenticationMethods -Remediate $null -TenantFilter $script:Tenant -Current $Prepared.Current

        $script:Written.Count | Should -Be 1
        $script:Written[0].isSelfServiceRegistrationAllowed | Should -Be $false
        $script:Written[0].isAttestationEnforced | Should -Be $false
    }

    It 'keeps <Method> at <Stored> while its setting is blank and <Situation>' -ForEach @(
        foreach ($Setting in @(
                @{ Method = 'FIDO2'; Index = 0; Variable = 'FIDO2SelfServiceRegistration'; Other = 'Voice'; OtherVariable = 'VoiceOfficePhoneAllowed' }
                @{ Method = 'Voice'; Index = 1; Variable = 'VoiceOfficePhoneAllowed'; Other = 'SMS'; OtherVariable = 'SMSUsableForSignIn' }
                @{ Method = 'SMS'; Index = 2; Variable = 'SMSUsableForSignIn'; Other = 'FIDO2'; OtherVariable = 'FIDO2SelfServiceRegistration' }
            )) {
            foreach ($Situation in 'a group is added', 'a group is excluded', 'the method is turned on', 'another setting is filled in') {
                foreach ($Stored in $true, $false) { $Setting + @{ Situation = $Situation; Stored = $Stored } }
            }
        }
    ) {
        Mock Resolve-CIPPBaselineDirectoryReference { @{ Matches = @{ Pilot = @(@{ id = 'g-pilot' }); Extra = @(@{ id = 'g-extra' }) } } }
        foreach ($Blank in 'absent', $null, '', @{ label = ''; value = '' }) {
            $Policy = Get-SettingsPolicy -Value $Stored -State $(if ($Situation -eq 'the method is turned on') { 'disabled' } else { 'enabled' })
            foreach ($Config in $Policy.authenticationMethodConfigurations) { $Config.includeTargets[0].id = 'g-pilot' }
            $Policy.authenticationMethodConfigurations[0].isAttestationEnforced = $Stored

            $Variables = @{ "${Method}Enabled" = $true; "${Method}Group" = 'Pilot' }
            if ("$Blank" -ne 'absent') { $Variables[$Variable] = $Blank }
            switch ($Situation) {
                'a group is added' { $Variables["${Method}Group"] = 'Pilot, Extra' }
                'a group is excluded' { $Variables["${Method}ExcludeGroup"] = 'Extra' }
                'another setting is filled in' {
                    # Both methods have another drift, so both are written
                    $Variables["${Method}ExcludeGroup"] = 'Extra'
                    $Variables["${Other}Enabled"] = $true
                    $Variables["${Other}Group"] = 'Pilot'
                    $Variables[$OtherVariable] = "$(-not $Stored)".ToLower()
                }
            }
            Invoke-Remediation -Variables $Variables -Policy $Policy

            $Body = @($script:Written.Where({ $_.id -eq $Policy.authenticationMethodConfigurations[$Index].id }))
            $Body.Count | Should -Be 1
            $Body[0].state | Should -Be 'enabled'
            $Body[0].includeTargets[0].id | Should -Be 'g-pilot'
            switch ($Method) {
                'FIDO2' {
                    $Body[0].isSelfServiceRegistrationAllowed | Should -Be $Stored
                    $Body[0].isAttestationEnforced | Should -Be $Stored
                }
                'Voice' { $Body[0].isOfficePhoneAllowed | Should -Be $Stored }
                'SMS' { $Body[0].includeTargets[0].isUsableForSignIn | Should -Be $Stored }
            }
            $script:Written.Count | Should -Be $(if ($Situation -eq 'another setting is filled in') { 2 } else { 1 })
        }
    }
}

Describe 'Get-CIPPBaselineFIDO2PasskeyProfilesState' {
    BeforeAll {
        # The OPERATOR profile is deliberately first: a hook that grabs the first profile
        # instead of resolving defaultPasskeyProfile grades the wrong object and fails here.
        $script:Fido2 = @{ defaultPasskeyProfile = 'p-default'; passkeyProfiles = @(
                @{ id = 'p-other'; name = 'Operator profile'; passkeyTypes = 'synced'; attestationEnforcement = 'disabled'; keyRestrictions = @{ isEnforced = $true; enforcementType = 'allow'; aaGuids = @('guid-1') } }
                @{ id = 'p-default'; name = 'Default'; passkeyTypes = 'deviceBound'; attestationEnforcement = 'registrationOnly'; keyRestrictions = @{ isEnforced = $false; enforcementType = 'block'; aaGuids = @() } }
            ) }
    }

    It 'grades the DEFAULT profile only - operator profiles are never graded' {
        # The operator profile (p-other) differs on every field; only the default profile
        # participates.
        Mock New-CIPPDbRequest { @($script:Fido2 | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ PasskeyTypes = 'deviceBound'; AttestationEnforcement = 'registrationOnly'; EnforceKeyRestrictions = $false; EnforcementType = 'block' } }
        $Prepared = Get-CIPPBaselineFIDO2PasskeyProfilesState -Item $Item -TenantFilter $script:Tenant
        (Get-Verdict -Expected $Prepared.Expected -Current $Prepared.Current).Count | Should -Be 0
    }

    It 'does not grade the hidden restriction type while restrictions are off (#1166)' {
        Mock New-CIPPDbRequest { @($script:Fido2 | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ PasskeyTypes = 'deviceBound'; AttestationEnforcement = 'registrationOnly'; EnforceKeyRestrictions = $false } }
        $Prepared = Get-CIPPBaselineFIDO2PasskeyProfilesState -Item $Item -TenantFilter $script:Tenant
        (Get-Verdict -Expected $Prepared.Expected -Current $Prepared.Current).Count | Should -Be 0
    }

    It 'keeps the tenant restriction type when writing with restrictions off' {
        Mock New-GraphPostRequest { $script:capturedBody = $body }
        $Current = [PSCustomObject]@{
            defaultProfileId = 'p-default'
            enforcementType  = 'block'
            allProfiles      = @($script:Fido2.passkeyProfiles | ConvertTo-Cached)
        }
        Invoke-CIPPBaselineFIDO2PasskeyProfiles -Remediate ([PSCustomObject]@{ passkeyTypes = 'synced'; attestationEnforcement = 'disabled'; enforceKeyRestrictions = $false; enforcementType = '' }) -TenantFilter $script:Tenant -Current $Current
        $Default = @(($script:capturedBody | ConvertFrom-Json).passkeyProfiles) | Where-Object { $_.id -eq 'p-default' }
        $Default.keyRestrictions.enforcementType | Should -Be 'block'
    }

    It 'refuses key restrictions with no AAGUIDs once Microsoft passkeys are opted out - allow mode would lock every authenticator out' {
        Mock New-CIPPDbRequest { @($script:Fido2 | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ PasskeyTypes = 'deviceBound'; AttestationEnforcement = 'registrationOnly'; EnforceKeyRestrictions = $true; AllowMicrosoftPasskeys = $false } }
        (Get-CIPPBaselineFIDO2PasskeyProfilesState -Item $Item -TenantFilter $script:Tenant).Current | Should -BeNullOrEmpty
    }

    It 'rewrites the default profile while resending every other profile untouched' {
        Mock New-GraphPostRequest { }
        $Current = [PSCustomObject]@{
            defaultProfileId = 'p-default'
            allProfiles      = @($script:Fido2.passkeyProfiles | ConvertTo-Cached)
        }
        Invoke-CIPPBaselineFIDO2PasskeyProfiles -Remediate ([PSCustomObject]@{ passkeyTypes = 'deviceBound'; attestationEnforcement = 'registrationOnly'; enforceKeyRestrictions = $false }) -TenantFilter $script:Tenant -Current $Current
        Should -Invoke New-GraphPostRequest -Times 1 -Exactly -ParameterFilter {
            $type -eq 'PATCH' -and $AsApp -eq $true -and $body -match 'p-other' -and $body -match 'guid-1'
        }
    }

    It 'expects enforcement whenever AAGUIDs are supplied, even with the enforce switch off' {
        # HubSpot 47469698699: Graph only retains a profile's AAGUID list while isEnforced = $true,
        # so the expected state must enforce when AAGUIDs are present or the executor's write (which
        # also enforces) would perpetually read back as drift.
        Mock New-CIPPDbRequest { @($script:Fido2 | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ PasskeyTypes = 'deviceBound'; AttestationEnforcement = 'registrationOnly'; EnforceKeyRestrictions = $false; EnforcementType = 'allow'; AAGUIDs = 'de1e552d-db1d-4423-a619-566b625cdc84'; AllowMicrosoftPasskeys = $false } }
        $Prepared = Get-CIPPBaselineFIDO2PasskeyProfilesState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Expected.keyRestrictionsEnforced | Should -BeTrue
        @($Prepared.Expected.aaGuids) | Should -Be @('de1e552d-db1d-4423-a619-566b625cdc84')
    }

    It 'enforces key restrictions in the PATCH when AAGUIDs are supplied without the enforce switch' {
        Mock New-GraphPostRequest { $script:capturedBody = $body }
        $Current = [PSCustomObject]@{
            defaultProfileId = 'p-default'
            allProfiles      = @($script:Fido2.passkeyProfiles | ConvertTo-Cached)
        }
        Invoke-CIPPBaselineFIDO2PasskeyProfiles -Remediate ([PSCustomObject]@{ passkeyTypes = 'deviceBound'; attestationEnforcement = 'registrationOnly'; enforceKeyRestrictions = $false; enforcementType = 'allow'; allowMicrosoftPasskeys = 'False'; aaGuids = 'de1e552d-db1d-4423-a619-566b625cdc84' }) -TenantFilter $script:Tenant -Current $Current
        $Body = $script:capturedBody | ConvertFrom-Json
        $Default = @($Body.passkeyProfiles) | Where-Object { $_.id -eq 'p-default' }
        $Default.keyRestrictions.isEnforced | Should -BeTrue
        @($Default.keyRestrictions.aaGuids) | Should -Be @('de1e552d-db1d-4423-a619-566b625cdc84')
    }

    It 'adds the Microsoft passkey AAGUIDs to an allow list by default, deduplicated' {
        Mock New-CIPPDbRequest { @($script:Fido2 | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ PasskeyTypes = 'deviceBound'; AttestationEnforcement = 'disabled'; EnforcementType = 'allow'; AAGUIDs = 'yubikey-guid, de1e552d-db1d-4423-a619-566b625cdc84' } }
        $Prepared = Get-CIPPBaselineFIDO2PasskeyProfilesState -Item $Item -TenantFilter $script:Tenant
        @($Prepared.Expected.aaGuids).Count | Should -Be 6
        $Prepared.Expected.aaGuids | Should -Contain 'yubikey-guid'
        $Prepared.Expected.aaGuids | Should -Contain '08987058-cadc-4b81-b6e1-30de50dcbe96'
    }

    It 'allows only the Microsoft passkeys when enforced with no AAGUIDs entered' {
        Mock New-CIPPDbRequest { @($script:Fido2 | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ PasskeyTypes = 'deviceBound'; AttestationEnforcement = 'disabled'; EnforceKeyRestrictions = $true } }
        $Prepared = Get-CIPPBaselineFIDO2PasskeyProfilesState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Expected.enforcementType | Should -Be 'allow'
        @($Prepared.Expected.aaGuids).Count | Should -Be 5
    }

    It 'never adds the Microsoft passkeys to a block list or turns enforcement on by itself' {
        Mock New-CIPPDbRequest { @($script:Fido2 | ConvertTo-Cached) }
        $Block = [PSCustomObject]@{ Variables = [PSCustomObject]@{ PasskeyTypes = 'deviceBound'; AttestationEnforcement = 'disabled'; EnforcementType = 'block'; AAGUIDs = 'bad-guid'; AllowMicrosoftPasskeys = $true } }
        @((Get-CIPPBaselineFIDO2PasskeyProfilesState -Item $Block -TenantFilter $script:Tenant).Expected.aaGuids) | Should -Be @('bad-guid')
        $Off = [PSCustomObject]@{ Variables = [PSCustomObject]@{ PasskeyTypes = 'deviceBound'; AttestationEnforcement = 'disabled'; AllowMicrosoftPasskeys = $true } }
        $Prepared = Get-CIPPBaselineFIDO2PasskeyProfilesState -Item $Off -TenantFilter $script:Tenant
        $Prepared.Expected.keyRestrictionsEnforced | Should -BeFalse
        @($Prepared.Expected.aaGuids).Count | Should -Be 0
    }

    It 'writes the Microsoft passkey AAGUIDs the hook expects' {
        Mock New-GraphPostRequest { $script:capturedBody = $body }
        $Current = [PSCustomObject]@{
            defaultProfileId = 'p-default'
            allProfiles      = @($script:Fido2.passkeyProfiles | ConvertTo-Cached)
        }
        Invoke-CIPPBaselineFIDO2PasskeyProfiles -Remediate ([PSCustomObject]@{ passkeyTypes = 'deviceBound'; attestationEnforcement = 'disabled'; enforceKeyRestrictions = 'True'; enforcementType = 'allow'; allowMicrosoftPasskeys = 'True'; aaGuids = '' }) -TenantFilter $script:Tenant -Current $Current
        $Default = @(($script:capturedBody | ConvertFrom-Json).passkeyProfiles) | Where-Object { $_.id -eq 'p-default' }
        $Default.keyRestrictions.isEnforced | Should -BeTrue
        @($Default.keyRestrictions.aaGuids).Count | Should -Be 5
    }

    It 'reads AAGUIDs saved by the picker as well as the legacy comma-separated string' {
        Mock New-CIPPDbRequest { @($script:Fido2 | ConvertTo-Cached) }
        $Expected = @('cb69481e-8ff7-4039-93ec-0a2729a154a8', 'ee882879-721c-4913-9775-3dfcce97072a')
        $Saved = @(
            # the picker's option wrappers, before the engine unwraps them
            , @(@(@{ label = 'YubiKey 5 Series (cb69481e-8ff7-4039-93ec-0a2729a154a8)'; value = 'cb69481e-8ff7-4039-93ec-0a2729a154a8' }, @{ label = 'YubiKey 5 Series (ee882879-721c-4913-9775-3dfcce97072a)'; value = 'ee882879-721c-4913-9775-3dfcce97072a' }) | ConvertTo-Cached)
            # the engine-unwrapped array
            , @('cb69481e-8ff7-4039-93ec-0a2729a154a8', 'ee882879-721c-4913-9775-3dfcce97072a')
            # a legacy comma-separated value
            , 'cb69481e-8ff7-4039-93ec-0a2729a154a8, ee882879-721c-4913-9775-3dfcce97072a'
        )
        foreach ($AAGUIDs in $Saved) {
            $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ PasskeyTypes = 'deviceBound'; AttestationEnforcement = 'disabled'; EnforceKeyRestrictions = $true; EnforcementType = 'allow'; AllowMicrosoftPasskeys = $false; AAGUIDs = $AAGUIDs } }
            @((Get-CIPPBaselineFIDO2PasskeyProfilesState -Item $Item -TenantFilter $script:Tenant).Expected.aaGuids) | Should -Be $Expected
        }
    }

    It 'writes AAGUIDs spliced in as a JSON array by the picker' {
        Mock New-GraphPostRequest { $script:capturedBody = $body }
        $Current = [PSCustomObject]@{
            defaultProfileId = 'p-default'
            allProfiles      = @($script:Fido2.passkeyProfiles | ConvertTo-Cached)
        }
        $Remediate = '{"passkeyTypes":"deviceBound","attestationEnforcement":"disabled","enforceKeyRestrictions":true,"enforcementType":"allow","allowMicrosoftPasskeys":false,"aaGuids":["cb69481e-8ff7-4039-93ec-0a2729a154a8","ee882879-721c-4913-9775-3dfcce97072a"]}' | ConvertFrom-Json
        Invoke-CIPPBaselineFIDO2PasskeyProfiles -Remediate $Remediate -TenantFilter $script:Tenant -Current $Current
        $Default = @(($script:capturedBody | ConvertFrom-Json).passkeyProfiles) | Where-Object { $_.id -eq 'p-default' }
        @($Default.keyRestrictions.aaGuids) | Should -Be @('cb69481e-8ff7-4039-93ec-0a2729a154a8', 'ee882879-721c-4913-9775-3dfcce97072a')
    }
}

Describe 'Get-CIPPBaselineOauthConsentState' {
    It 'grades additively: includes an operator added are never drift' {
        Mock New-CIPPDbRequest { @(@{ permissionGrantPolicyIdsAssignedToDefaultUserRole = @('ManagePermissionGrantsForSelf.cipp-consent-policy') } | ConvertTo-Cached) }
        Mock New-GraphGetRequest { @(
                (@{ permissionType = 'delegated'; clientApplicationIds = @('00b41c95-dab0-4487-9791-b9d2c32c80f2') } | ConvertTo-Cached),
                (@{ permissionType = 'delegated'; clientApplicationIds = @('operator-added-app') } | ConvertTo-Cached)
            ) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{} }
        $Prepared = Get-CIPPBaselineOauthConsentState -Item $Item -TenantFilter $script:Tenant
        (Get-Verdict -Expected $Prepared.Expected -Current $Prepared.Current).Count | Should -Be 0
    }

    It 'requires BOTH a delegated and an application include per allowed app' {
        Mock New-CIPPDbRequest { @(@{ permissionGrantPolicyIdsAssignedToDefaultUserRole = @('ManagePermissionGrantsForSelf.cipp-consent-policy') } | ConvertTo-Cached) }
        Mock New-GraphGetRequest { @(
                (@{ permissionType = 'delegated'; clientApplicationIds = @('00b41c95-dab0-4487-9791-b9d2c32c80f2') } | ConvertTo-Cached),
                (@{ permissionType = 'delegated'; clientApplicationIds = @('app-1') } | ConvertTo-Cached)
            ) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ AllowedApps = 'app-1' } }
        $Prepared = Get-CIPPBaselineOauthConsentState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Current.missingIncludes | Should -Be @('application|app-1')
    }

    Context 'low-risk consent' {
        BeforeAll {
            $script:TenantId = 'eda053f2-4add-41dc-9feb-78a5fc0934c9'
            $script:LowItem = [PSCustomObject]@{ Variables = [PSCustomObject]@{ AllowLowRisk = $true } }
            $script:O365Include = @{ permissionType = 'delegated'; permissionClassification = 'all'; clientApplicationIds = @('00b41c95-dab0-4487-9791-b9d2c32c80f2') }
            $script:VerifiedInclude = @{ permissionType = 'delegated'; permissionClassification = 'low'; clientApplicationIds = @('all'); clientApplicationTenantIds = @('all'); clientApplicationsFromVerifiedPublisherOnly = $true }
            $script:OwnInclude = @{ permissionType = 'delegated'; permissionClassification = 'low'; clientApplicationIds = @('all'); clientApplicationTenantIds = @($script:TenantId); clientApplicationsFromVerifiedPublisherOnly = $false }
            $script:AllClassified = @('email', 'offline_access', 'openid', 'profile', 'User.Read') | ForEach-Object { @{ permissionName = $_; classification = 'low' } }
        }
        BeforeEach {
            Mock Get-Tenants { [PSCustomObject]@{ customerId = $script:TenantId } }
            Mock New-GraphPostRequest { }
        }

        It 'is in line when both low-risk includes and the classifications exist' {
            Mock New-CIPPDbRequest { @(@{ permissionGrantPolicyIdsAssignedToDefaultUserRole = @('ManagePermissionGrantsForSelf.cipp-consent-policy') } | ConvertTo-Cached) }
            Mock New-GraphGetRequest {
                if ($uri -match 'delegatedPermissionClassifications') { @($script:AllClassified | ConvertTo-Cached) }
                else { @(($script:O365Include, $script:VerifiedInclude, $script:OwnInclude) | ConvertTo-Cached) }
            }
            $Prepared = Get-CIPPBaselineOauthConsentState -Item $script:LowItem -TenantFilter $script:Tenant
            (Get-Verdict -Expected $Prepared.Expected -Current $Prepared.Current).Count | Should -Be 0
        }

        It 'never grades low-risk parts while the option is off' {
            Mock New-CIPPDbRequest { @(@{ permissionGrantPolicyIdsAssignedToDefaultUserRole = @('ManagePermissionGrantsForSelf.cipp-consent-policy') } | ConvertTo-Cached) }
            Mock New-GraphGetRequest { @($script:O365Include | ConvertTo-Cached) }
            $Prepared = Get-CIPPBaselineOauthConsentState -Item ([PSCustomObject]@{ Variables = [PSCustomObject]@{ AllowLowRisk = $false } }) -TenantFilter $script:Tenant
            (Get-Verdict -Expected $Prepared.Expected -Current $Prepared.Current).Count | Should -Be 0
            $Prepared.Expected.PSObject.Properties['missingClassifications'] | Should -BeNullOrEmpty
            Should -Invoke Get-Tenants -Times 0
        }

        It 'moves a tenant off Microsoft''s low-risk policy, adds what is missing and keeps Teams consent entries' {
            Mock New-CIPPDbRequest { @(@{ permissionGrantPolicyIdsAssignedToDefaultUserRole = @('ManagePermissionGrantsForSelf.microsoft-user-default-low', 'ManagePermissionGrantsForOwnedResource.microsoft-dynamically-managed-permissions-for-team') } | ConvertTo-Cached) }
            Mock New-GraphGetRequest {
                if ($uri -match 'delegatedPermissionClassifications') { @(@{ permissionName = 'openid'; classification = 'low' } | ConvertTo-Cached) }
                else { @(($script:O365Include, $script:VerifiedInclude) | ConvertTo-Cached) }
            }
            $Prepared = Get-CIPPBaselineOauthConsentState -Item $script:LowItem -TenantFilter $script:Tenant
            $Prepared.Current.consentPolicyAssigned | Should -BeFalse
            $Prepared.Current.missingIncludes | Should -Be @('delegated|low|own')
            $Prepared.Current.missingClassifications | Should -Be @('email', 'offline_access', 'profile', 'User.Read')

            Invoke-CIPPBaselineOauthConsent -Remediate $null -TenantFilter $script:Tenant -Current $Prepared.Current
            Should -Invoke New-GraphPostRequest -Times 1 -ParameterFilter {
                $uri -match '/includes$' -and ($body | ConvertFrom-Json).permissionClassification -eq 'low' -and
                @(($body | ConvertFrom-Json).clientApplicationTenantIds) -contains $script:TenantId
            }
            Should -Invoke New-GraphPostRequest -Times 4 -ParameterFilter { $uri -match 'delegatedPermissionClassifications' }
            Should -Invoke New-GraphPostRequest -Times 1 -ParameterFilter {
                $type -eq 'PATCH' -and
                (@(($body | ConvertFrom-Json).permissionGrantPolicyIdsAssignedToDefaultUserRole) -join ',') -eq 'ManagePermissionGrantsForOwnedResource.microsoft-dynamically-managed-permissions-for-team,ManagePermissionGrantsForSelf.cipp-consent-policy'
            }
        }
    }
}

Describe 'Get-CIPPBaselineDisableSelfServiceLicensesState' {
    BeforeAll {
        $script:Products = @(
            @{ productId = 'CFQ7TTC0KP0N'; productName = 'Power Automate'; policyValue = 'Enabled' }
            @{ productId = 'CFQ7TTC0KXG7'; productName = 'Power BI Pro'; policyValue = 'Disabled' }
            @{ productId = 'autoclaim'; productName = 'Trial Autoclaim'; policyValue = 'Enabled' }
        )
    }

    It 'excluded product ids are expected Enabled, everything else Disabled' {
        Mock New-CIPPDbRequest {
            if ($Type -eq 'SelfServicePurchaseProducts') { @($script:Products | ConvertTo-Cached) }
            else { @(@{ allowedToSignUpEmailBasedSubscriptions = $false } | ConvertTo-Cached) }
        }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ Exclusions = 'CFQ7TTC0KP0N' } }
        $Prepared = Get-CIPPBaselineDisableSelfServiceLicensesState -Item $Item -TenantFilter $script:Tenant
        @($Prepared.Current.productsOutOfPolicy).Count | Should -Be 0
    }

    It 'grades autoclaim only when trials are disabled, and routes each offender to its endpoint' {
        Mock New-CIPPDbRequest {
            if ($Type -eq 'SelfServicePurchaseProducts') { @($script:Products | ConvertTo-Cached) }
            else { @(@{ allowedToSignUpEmailBasedSubscriptions = $true } | ConvertTo-Cached) }
        }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ DisableTrials = $true } }
        $Prepared = Get-CIPPBaselineDisableSelfServiceLicensesState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Current.productsOutOfPolicy | Should -Contain 'Trial Autoclaim'
        $Prepared.Current.productsOutOfPolicy | Should -Contain 'Email Based Subscriptions'
        Mock New-GraphPostRequest { }
        Invoke-CIPPBaselineDisableSelfServiceLicenses -Remediate $null -TenantFilter $script:Tenant -Current $Prepared.Current
        Should -Invoke New-GraphPostRequest -ParameterFilter { $uri -match 'autoclaim' }
        Should -Invoke New-GraphPostRequest -ParameterFilter { $uri -match 'authorizationPolicy' -and $type -eq 'PATCH' }
        Should -Invoke New-GraphPostRequest -ParameterFilter { $uri -match 'licensing.m365.microsoft.com' -and $type -eq 'PUT' -and $AsApp }
    }
}

Describe 'Get-CIPPBaselineCopilotLimitedModeState' {
    It 'disabled posture grades the flag alone - no group needed' {
        Mock New-CIPPDbRequest { @(@{ isEnabledForGroup = $false; groupId = $null } | ConvertTo-Cached) }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ LimitedModeEnabled = $false } }
        $Prepared = Get-CIPPBaselineCopilotLimitedModeState -Item $Item -TenantFilter $script:Tenant
        (Get-Verdict -Expected $Prepared.Expected -Current $Prepared.Current).Count | Should -Be 0
    }

    It 'enabled posture with an unresolvable group reports No Data, never a fake verdict' {
        Mock New-CIPPDbRequest {
            if ($Type -eq 'CopilotAdminSettings') { @(@{ isEnabledForGroup = $false; groupId = $null } | ConvertTo-Cached) } else { @() }
        }
        $Item = [PSCustomObject]@{ Variables = [PSCustomObject]@{ LimitedModeEnabled = $true; GroupName = 'Missing Group' } }
        $Prepared = Get-CIPPBaselineCopilotLimitedModeState -Item $Item -TenantFilter $script:Tenant
        $Prepared.Current | Should -BeNullOrEmpty
        $Prepared.ConfigError | Should -BeTrue
        $Prepared.NoDataReason | Should -Be "no group named 'Missing Group' exists in this tenant"
    }
}
