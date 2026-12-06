$script:ADSBPolicy = [ordered]@{
    'Domain controller: LDAP server signing requirements' = @{
        Key = 'Services\NTDS\Parameters\LDAPServerIntegrity'; Type = 'Number'; Expected = '2'; Reference = $script:ADSBReference.LdapSigning
    }
    'Domain controller: LDAP server channel binding token requirements' = @{
        Key = 'Services\NTDS\Parameters\LdapEnforceChannelBinding'; Type = 'Number'; Expected = '2'; Reference = $script:ADSBReference.LdapChannelBinding
    }
    'Microsoft network server: Digitally sign communications (always)' = @{
        Key = 'Services\LanManServer\Parameters\RequireSecuritySignature'; Type = 'Boolean'; Expected = '1'; Reference = $script:ADSBReference.SmbSigning
    }
    'Microsoft network client: Digitally sign communications (always)' = @{
        Key = 'Services\LanmanWorkstation\Parameters\RequireSecuritySignature'; Type = 'Boolean'; Expected = '1'; Reference = $script:ADSBReference.SmbClientSigning
    }
    'Network security: Restrict NTLM: Incoming NTLM traffic' = @{
        Key = 'Control\Lsa\MSV1_0\RestrictReceivingNTLMTraffic'; Type = 'Number'; Reference = $script:ADSBReference.NtlmIncoming
    }
    'Network security: Restrict NTLM: Audit Incoming NTLM traffic' = @{
        Key = 'Control\Lsa\MSV1_0\AuditReceivingNTLMTraffic'; Type = 'Number'; Reference = $script:ADSBReference.NtlmAudit
    }
    'Network security: Restrict NTLM: Add server exceptions in this domain' = @{
        Key = 'Services\Netlogon\Parameters\DCAllowedNTLMServers'; Type = 'List'; Reference = $script:ADSBReference.NtlmExceptions
    }
    'Network security: Do not store LAN Manager hash value on next password change' = @{
        Key = 'Control\Lsa\NoLMHash'; Type = 'Boolean'; Expected = '1'; Reference = $script:ADSBReference.LanManagerHash
    }
    'Network security: LAN Manager authentication level' = @{
        Key = 'Control\Lsa\LmCompatibilityLevel'; Type = 'Number'; Expected = '5'; Reference = $script:ADSBReference.LanManagerLevel
    }
}

function ConvertTo-ADSBGpoXml {
    param([string]$Report)

    $settings = [System.Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $inputText = [System.IO.StringReader]::new($Report)
    $reader = $null
    try {
        $reader = [System.Xml.XmlReader]::Create($inputText, $settings)
        $document = [System.Xml.XmlDocument]::new()
        $document.XmlResolver = $null
        $document.Load($reader)
        return ,$document
    }
    finally {
        if ($reader) {
            $reader.Dispose()
        }
        $inputText.Dispose()
    }
}

function Get-ADSBGpoPolicyNode {
    param(
        [System.Xml.XmlElement]$Gpo,
        [System.Xml.XmlNamespaceManager]$Namespaces
    )

    foreach ($extension in $Gpo.SelectNodes('g:Computer/g:ExtensionData/g:Extension', $Namespaces)) {
        $type = $extension.GetAttribute('type', $Namespaces.LookupNamespace('xsi')) -csplit ':', 2
        $typeName = $type[-1]
        $prefix = ''
        if ($type.Count -eq 2) {
            $prefix = $type[0]
        }
        $typeNamespace = $extension.GetNamespaceOfPrefix($prefix)

        if ($typeName -ceq 'SecuritySettings' -and $typeNamespace -ceq $Namespaces.LookupNamespace('sec')) {
            foreach ($option in $extension.SelectNodes('sec:SecurityOptions[sec:KeyName]', $Namespaces)) {
                [pscustomobject]@{
                    Key         = $option.SelectSingleNode('sec:KeyName', $Namespaces).InnerText.Trim()
                    NumberPath  = 'sec:SettingNumber'
                    BooleanPath = 'sec:SettingBoolean'
                    StringPath  = 'sec:SettingString | sec:SettingStrings/*'
                    ListPath    = 'sec:SettingStrings'
                    DisplayPath = 'sec:Display/sec:DisplayString'
                    Node        = $option
                }
            }
        }
        if ($typeName -ceq 'RegistrySettings' -and $typeNamespace -ceq $Namespaces.LookupNamespace('reg')) {
            foreach ($setting in $extension.SelectNodes('reg:RegistrySetting[reg:KeyPath]', $Namespaces)) {
                $keyPath = $setting.SelectSingleNode('reg:KeyPath', $Namespaces).InnerText.Trim()
                foreach ($value in $setting.SelectNodes('reg:Value[reg:Name]', $Namespaces)) {
                    $valueName = $value.SelectSingleNode('reg:Name', $Namespaces).InnerText.Trim()
                    [pscustomobject]@{
                        Key         = "MACHINE\$keyPath\$valueName"
                        NumberPath  = 'reg:Number'
                        BooleanPath = 'reg:Boolean'
                        StringPath  = 'reg:String | reg:MultiString/*'
                        ListPath    = 'reg:MultiString'
                        DisplayPath = $null
                        Node        = $value
                    }
                }
            }
        }
    }
}

function Get-ADSBGpoPolicyValue {
    param(
        [object]$Record,
        [string]$Type,
        [System.Xml.XmlNamespaceManager]$Namespaces
    )

    $node = $Record.Node
    if ($Type -eq 'List') {
        $values = foreach ($field in $node.SelectNodes($Record.StringPath, $Namespaces)) {
            if ($field.InnerText.Trim()) {
                $field.InnerText.Trim()
            }
        }
        $value = $values -join ', '
        if ($value) {
            return $value
        }
        $list = $node.SelectSingleNode($Record.ListPath, $Namespaces)
        if ($list -and -not $list.HasChildNodes -and $list.GetAttribute('nil', $Namespaces.LookupNamespace('xsi')) -notin 'true', '1') {
            return 'empty list'
        }
    }
    else {
        $number = $node.SelectSingleNode($Record.NumberPath, $Namespaces)
        if ($number) {
            $parsed = 0
            if ([int]::TryParse($number.InnerText.Trim(), [ref]$parsed)) {
                if ($Type -eq 'Boolean' -and $parsed -notin 0, 1) {
                    throw 'Expected a Boolean setting value.'
                }
                return [string]$parsed
            }
            throw 'Expected a numeric setting value.'
        }
        if ($Type -eq 'Boolean') {
            $boolean = $node.SelectSingleNode($Record.BooleanPath, $Namespaces)
            if ($boolean) {
                $value = $boolean.InnerText.Trim()
                if ($value -cin 'true', 'false', '0', '1') {
                    return $value
                }
                throw 'Expected a Boolean setting value.'
            }
        }
    }
    if ($Record.DisplayPath) {
        $display = $node.SelectSingleNode($Record.DisplayPath, $Namespaces)
        if ($display -and $display.InnerText.Trim() -in 'Not defined', 'Not configured') {
            return $display.InnerText.Trim()
        }
    }
    throw 'Setting value unavailable.'
}
