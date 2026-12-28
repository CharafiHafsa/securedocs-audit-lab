$ErrorActionPreference = "Stop"

$base = "security-audit/01-reconnaissance/evidence/actuator"
$inputFile = Join-Path $base "actuator_configprops-readable.json"
$outputCsv = Join-Path $base "configprops-sensitive-analysis.csv"
$logFile = "security-audit/execution-logs/reconnaissance/configprops-sensitive-check.txt"

if (-not (Test-Path $inputFile)) {
    throw "Fichier introuvable : $inputFile"
}

$logDirectory = Split-Path $logFile -Parent
New-Item -ItemType Directory -Force -Path $logDirectory | Out-Null

$transcriptStarted = $false

try {
    Start-Transcript -Path $logFile -Force | Out-Null
    $transcriptStarted = $true

    $json = Get-Content $inputFile -Raw | ConvertFrom-Json

    function Get-SafeStatus($value) {
        if ($null -eq $value) {
            return "Null or unavailable"
        }

        if ($value -is [string]) {
            if ($value.Length -eq 0) {
                return "Empty"
            }
            if ($value -match '^(?i)(\*+|<redacted>|\[redacted\])$') {
                return "Masked"
            }
            return "Value present - not displayed"
        }

        return "Non-string value present - not displayed"
    }

    $context = $json.contexts.application

    if ($null -eq $context -or $null -eq $context.beans) {
        throw "Structure JSON inattendue : contexts.application.beans introuvable."
    }

    Write-Host "`n=== 1. Configuration de showValues ===" -ForegroundColor Cyan

    $showValuesResults = foreach ($bean in $context.beans.PSObject.Properties) {
        if ($bean.Name -match 'configprops|ConfigurationPropertiesReportEndpointProperties') {

            foreach ($sectionName in @("properties", "inputs")) {
                $section = $bean.Value.$sectionName

                if ($null -ne $section) {
                    $setting = $section.PSObject.Properties["showValues"]

                    if ($null -ne $setting) {
                        $value = $setting.Value

                        if ($value -is [string]) {
                            $displayValue = $value
                        } else {
                            $displayValue = "[Non-string value]"
                        }

                        [PSCustomObject]@{
                            Bean       = $bean.Name
                            Section    = $sectionName
                            ShowValues = $displayValue
                        }
                    }
                }
            }
        }
    }

    if ($showValuesResults) {
        $showValuesResults | Format-List *
    } else {
        Write-Host "Aucun paramètre showValues trouvé dans les beans ciblés."
    }

    Write-Host "`n=== 2. Vérification des propriétés sensibles ===" -ForegroundColor Cyan

    $pattern = '(?i)(password|secret|token|credential|api.?key|private.?key|data.?key)'

    $results = foreach ($bean in $context.beans.PSObject.Properties) {
        foreach ($sectionName in @("properties", "inputs")) {

            $section = $bean.Value.$sectionName

            if ($null -ne $section) {
                foreach ($property in $section.PSObject.Properties) {

                    if ($property.Name -match $pattern) {
                        $value = $property.Value

                        # Ne jamais afficher la valeur réelle.
                        if ($value -is [PSCustomObject] -and
                            $null -ne $value.PSObject.Properties["value"]) {
                            $value = $value.value
                        }

                        [PSCustomObject]@{
                            Bean       = $bean.Name
                            Section    = $sectionName
                            Property   = $property.Name
                            ValueStatus = Get-SafeStatus $value
                        }
                    }
                }
            }
        }
    }

    if ($results) {
        $results |
            Sort-Object Bean, Property, Section -Unique |
            Format-List *

        $results |
            Sort-Object Bean, Property, Section -Unique |
            Export-Csv -Path $outputCsv -NoTypeInformation -Encoding UTF8

        Write-Host "`nAnalyse CSV enregistrée : $outputCsv" -ForegroundColor Green
    } else {
        Write-Host "Aucune propriété sensible détectée par le filtre."
    }

    Write-Host "`nVérification terminée. Aucune valeur secrète n'a été affichée." -ForegroundColor Green
}
finally {
    if ($transcriptStarted) {
        Stop-Transcript | Out-Null
    }
}