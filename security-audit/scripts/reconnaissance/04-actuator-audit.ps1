
# 04-actuator-audit.ps1
# Authorized local security assessment

$BaseUrl = "http://localhost:8080"
$Evidence = "security-audit/01-reconnaissance/evidence/actuator"
$Logs = "security-audit/execution-logs/reconnaissance"

New-Item -ItemType Directory -Force -Path $Evidence, $Logs | Out-Null

$paths = @(
    "/actuator",
    "/actuator/health",
    "/actuator/info",
    "/actuator/env",
    "/actuator/configprops",
    "/actuator/loggers",
    "/actuator/metrics",
    "/actuator/mappings",
    "/actuator/scheduledtasks"
)

$results = foreach ($path in $paths) {

    $status = "Connection Error"
    $length = 0
    $errorMessage = ""

    try {
        $response = Invoke-WebRequest `
            -Uri "$BaseUrl$path" `
            -Method GET `
            -UseBasicParsing `
            -TimeoutSec 10 `
            -ErrorAction Stop

        $status = [int]$response.StatusCode
        $length = $response.RawContentLength

        $response.Content |
            Set-Content "$Evidence/$($path.Trim('/').Replace('/', '_'))-response.txt" -Encoding UTF8
    }
    catch {
        $errorMessage = $_.Exception.Message

        if ($_.Exception.Response) {
            $status = [int]$_.Exception.Response.StatusCode
        }
    }

    [PSCustomObject]@{
        Endpoint = $path
        Status = $status
        Length = $length
        Error = $errorMessage
    }
}

$results |
    Export-Csv "$Evidence/actuator-endpoints.csv" -NoTypeInformation -Encoding UTF8

$results |
    Format-Table -AutoSize |
    Out-String |
    Tee-Object -FilePath "$Logs/actuator-audit.txt"

Write-Host "`nActuator audit completed!" -ForegroundColor Green
