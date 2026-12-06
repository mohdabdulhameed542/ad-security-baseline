$script:ADSBPolicy = [ordered]@{
    'Domain controller: LDAP server signing requirements' = $script:ADSBReference.LdapSigning
    'Domain controller: LDAP server channel binding token requirements' = $script:ADSBReference.LdapChannelBinding
    'Microsoft network server: Digitally sign communications (always)' = $script:ADSBReference.SmbSigning
    'Microsoft network client: Digitally sign communications (always)' = $script:ADSBReference.SmbSigning
    'Network security: Restrict NTLM: Incoming NTLM traffic' = $script:ADSBReference.NtlmIncoming
    'Network security: Restrict NTLM: Audit Incoming NTLM traffic' = $script:ADSBReference.NtlmIncoming
    'Network security: Restrict NTLM: Add server exceptions in this domain' = $script:ADSBReference.NtlmIncoming
    'Network security: Do not store LAN Manager hash value on next password change' = $script:ADSBReference.LanManagerHash
    'Network security: LAN Manager authentication level' = $script:ADSBReference.LanManagerLevel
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

function Get-ADSBGpoPolicyValue {
    param([System.Xml.XmlElement]$Label)

    $record = $Label.ParentNode
    if ($record.LocalName -eq 'Display') {
        $record = $record.ParentNode
    }
    $fields = foreach ($child in $record.ChildNodes) {
        if ($child.LocalName -like 'Setting*' -or $child.LocalName -in 'Value', 'State', 'Data') {
            $child
        }
    }
    if (-not $fields) {
        $fields = $record.SelectNodes("./*[local-name()='Display']/*[local-name()='DisplayString' or local-name()='Value']")
    }

    $values = foreach ($field in $fields) {
        foreach ($leaf in $field.SelectNodes('descendant-or-self::*[not(*)]')) {
            if ($leaf.InnerText.Trim()) {
                $leaf.InnerText.Trim()
            }
        }
    }
    $values -join ', '
}
