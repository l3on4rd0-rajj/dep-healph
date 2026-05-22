$sbom = Get-Content sbom.cdx.json -Raw | ConvertFrom-Json
$body = @{ sbom = $sbom } | ConvertTo-Json -Depth 100
$response = Invoke-WebRequest -Uri http://localhost:3000/eol-report -Method POST -ContentType 'application/json' -Body $body
$result = $response.Content | ConvertFrom-Json
Write-Host "Total componentes:" $result.summary.total
Write-Host "Relatório gerado em:" $result.generatedAt
Write-Host ""
Write-Host "Primeiros 3 componentes:"
$result.components | Select-Object -First 3 | ForEach-Object {
    Write-Host "$($_.name)@$($_.version) - Health: $($_.health) - Package Status: $($_.packageStatus)"
}
