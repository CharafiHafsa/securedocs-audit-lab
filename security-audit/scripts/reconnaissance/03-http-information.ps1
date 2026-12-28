
# 03-http-information.ps1
# OpenAPI extraction and public endpoint inspection
# Compatible with Windows PowerShell 5.1

$BaseUrl = "http://localhost:8080"
$Evidence = "security-audit/01-reconnaissance/evidence"
$Logs = "security-audit/execution-logs/reconnaissance"

New-Item -ItemType Directory -Force -Path $Evidence, $Logs | Out-Null

# 1. Download OpenAPI specification
try {
    $apiResponse = Invoke-WebRequest `
        -Uri "$BaseUrl/v3/api-docs" `
        -UseBasicParsing `
        -TimeoutSec 10 `
        -ErrorAction Stop

    $apiResponse.Content |
        Set-Content "$Evidence/openapi.json" -Encoding UTF8

    $api = $apiResponse.Content | ConvertFrom-Json

    # 2. Extract documented endpoints and HTTP methods
    $endpoints = foreach ($path in $api.paths.PSObject.Properties) {
        foreach ($method in $path.Value.PSObject.Properties) {
            [PSCustomObject]@{
                Path        = $path.Name
                Method      = $method.Name.ToUpper()
                Summary     = $method.Value.summary
                OperationId = $method.Value.operationId
                Tags        = ($method.Value.tags -join ", ")
            }
        }
    }

    $endpoints |
        Sort-Object Path, Method |
        Export-Csv "$Evidence/endpoints-from-openapi.csv" `
        -NoTypeInformation -Encoding UTF8

    $endpoints |
        Format-Table -AutoSize |
        Out-String |
        Set-Content "$Logs/openapi-extraction.txt" -Encoding UTF8

    Write-Host "OpenAPI extraction completed." -ForegroundColor Green
}
catch {
    Write-Host "OpenAPI extraction failed: $($_.Exception.Message)" -ForegroundColor Red
}

# 3. Inspect publicly accessible endpoints
$publicPaths = @(
    "/",
    "/actuator",
    "/actuator/health",
    "/swagger-ui/index.html"
)

foreach ($path in $publicPaths) {
    $safeName = $path.Trim("/") -replace "[^a-zA-Z0-9]+", "_"

    if ([string]::IsNullOrWhiteSpace($safeName)) {
        $safeName = "homepage"
    }

    try {
        $response = Invoke-WebRequest `
            -Uri "$BaseUrl$path" `
            -UseBasicParsing `
            -TimeoutSec 10 `
            -ErrorAction Stop

        $response.Content |
            Set-Content "$Evidence/$safeName-response.txt" -Encoding UTF8

        $response.Headers |
            Out-String |
            Set-Content "$Evidence/$safeName-headers.txt" -Encoding UTF8

        Write-Host "$path : $($response.StatusCode)" -ForegroundColor Green
    }
    catch {
        Write-Host "$path : $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

Write-Host "`nHTTP information collection completed!" -ForegroundColor Green