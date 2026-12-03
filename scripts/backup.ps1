
$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

$timestamp = Get-Date -Format "yyyy-MM-dd_HH-mm-ss"

$backupDir = Join-Path $root "backups\encrypted"
$workDir = Join-Path $backupDir "temp_$timestamp"

$sevenZip = "C:\Program Files\7-Zip\7z.exe"

$archive = Join-Path $backupDir "authshield_$timestamp.7z"

function Invoke-Docker {

    & docker @args

    if ($LASTEXITCODE -ne 0) {
        throw "Docker command failed"
    }

}

if (!(Test-Path $sevenZip)) {
    throw "7-Zip is not installed"
}

New-Item -ItemType Directory -Force -Path $workDir |
    Out-Null

$verified = $false

try {

    # STEP 1: MongoDB Backup

    Write-Host "[1/5] Creating MongoDB backup" -ForegroundColor Cyan

    Invoke-Docker compose --env-file .env.docker exec mongodb sh -c 'umask 077; mongodump --username "$MONGO_INITDB_ROOT_USERNAME" --authenticationDatabase admin --db authshield --archive=/tmp/authshield-mongo.gz --gzip'

    Invoke-Docker compose --env-file .env.docker cp "mongodb:/tmp/authshield-mongo.gz" "$workDir\mongodb.archive.gz"

    # STEP 2: Redis Backup

    Write-Host "[2/5] Creating Redis backup" -ForegroundColor Cyan

    $redisBackupScript = @'
set -eu
umask 077

export REDISCLI_AUTH="$(cat /run/secrets/redis_password)"

redis-cli ping

redis-cli --rdb /tmp/authshield-redis.rdb

redis-check-rdb /tmp/authshield-redis.rdb
'@

    $redisBackupScript |
        docker compose --env-file .env.docker exec -T redis sh -c "tr -d '\015' | sh"

    if ($LASTEXITCODE -ne 0) {
        throw "Redis backup failed"
    }

    Invoke-Docker compose --env-file .env.docker cp "redis:/tmp/authshield-redis.rdb" "$workDir\redis.rdb"

    # Validate backup files

    $requiredFiles = @(
        "$workDir\mongodb.archive.gz",
        "$workDir\redis.rdb"
    )

    foreach ($file in $requiredFiles) {

        if (!(Test-Path -LiteralPath $file)) {
            throw "Required backup file missing"
        }

        if ((Get-Item -LiteralPath $file).Length -eq 0) {
            throw "Backup file is empty"
        }

    }

    Write-Host "[OK] Backup files validated" -ForegroundColor Green

    # STEP 3: Generate checksums
    # Hash only database files before creating the CSV

    Write-Host "[3/5] Generating checksums" -ForegroundColor Cyan

    $checksums = foreach ($file in $requiredFiles) {

        $hash = Get-FileHash `
            -LiteralPath $file `
            -Algorithm SHA256

        [PSCustomObject]@{
            File = Split-Path $file -Leaf
            Hash = $hash.Hash
        }

    }

    $checksums | Export-Csv `
        -LiteralPath "$workDir\checksums.csv" `
        -NoTypeInformation

    Write-Host "[OK] SHA-256 checksums generated" -ForegroundColor Green

    # STEP 4: Encrypt backup

    Write-Host "[4/5] Encrypting backup" -ForegroundColor Cyan

    Write-Host "Enter a strong backup password when prompted."

    & $sevenZip a -t7z -mhe=on -p $archive "$workDir\*"

    if ($LASTEXITCODE -ne 0) {
        throw "Backup encryption failed"
    }

    # STEP 5: Verify encrypted archive

    Write-Host "[5/5] Verifying encrypted archive" -ForegroundColor Cyan

    & $sevenZip t $archive

    if ($LASTEXITCODE -ne 0) {
        throw "Archive verification failed"
    }

    Get-FileHash `
        -LiteralPath $archive `
        -Algorithm SHA256 |
        Export-Csv `
            -LiteralPath "$archive.sha256.csv" `
            -NoTypeInformation

    $verified = $true

    Write-Host ""
    Write-Host "[SUCCESS] Backup completed" -ForegroundColor Green
    Write-Host "Backup location:"
    Write-Host $archive

}
finally {

    if ($verified) {

        Remove-Item $workDir -Recurse -Force

        docker compose --env-file .env.docker exec -T mongodb rm -f /tmp/authshield-mongo.gz

        if ($LASTEXITCODE -ne 0) {
            Write-Warning "MongoDB temporary file cleanup failed"
        }

        docker compose --env-file .env.docker exec -T redis rm -f /tmp/authshield-redis.rdb

        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Redis temporary file cleanup failed"
        }

    }
    else {

        Write-Warning "Backup incomplete."

        Write-Warning "Temporary files may contain sensitive data."

        Write-Warning "Protect and remove them after troubleshooting."

    }

}
