
# 02-http-discovery.ps1
# Compatible with Windows PowerShell 5.1 and PowerShell 7+

$BaseUrl = "http://localhost:8080"
$Root = "security-audit"

$Out = "$Root/01-reconnaissance/evidence"
$Logs = "$Root/execution-logs/reconnaissance"

New-Item -ItemType Directory -Force -Path $Out, $Logs | Out-Null

$paths = @(
    "/",
    "/api/auth/register",
    "/api/auth/login",
    "/api/resources",
    "/api/admin/users",
    "/v3/api-docs",
    "/swagger-ui/index.html",
    "/actuator",
    "/actuator/health"
)

$results = foreach ($path in $paths) {

    $url = "$BaseUrl$path"
    $status = "Connection Error"
    $length = 0
    $errorMessage = ""

    try {
        $response = Invoke-WebRequest `
            -Uri $url `
            -Method GET `
            -UseBasicParsing `
            -TimeoutSec 5 `
            -ErrorAction Stop

        $status = [int]$response.StatusCode
        $length = $response.RawContentLength
    }
    catch {
        $errorMessage = $_.Exception.Message

        # HTTP errors such as 401, 403 and 404 are still valid responses.
        if ($_.Exception.Response) {
            $status = [int]$_.Exception.Response.StatusCode
            try {
                $length = $_.Exception.Response.ContentLength
            }
            catch {
                $length = 0
            }
        }
    }

    [PSCustomObject]@{
        Endpoint = $path
        Status   = $status
        Length   = $length
        Error    = $errorMessage
    }
}

# Save CSV evidence
$results |
    Export-Csv "$Out/http-discovery.csv" `
    -NoTypeInformation -Encoding UTF8

# Save readable execution log
$results |
    Format-Table -AutoSize |
    Out-String |
    Tee-Object -FilePath "$Logs/http-discovery.txt"

Write-Host "`nHTTP Discovery completed!" -ForegroundColor Green
Write-Host "CSV: $Out/http-discovery.csv"
Write-Host "Log: $Logs/http-discovery.txt"
