$ErrorActionPreference = "Stop"

$AppRoot = $PSScriptRoot
$RepoRoot = Split-Path -Parent $AppRoot
$JavaBin = "C:\Program Files\Android\Android Studio\jbr\bin"
$Javac = Join-Path $JavaBin "javac.exe"
$Java = Join-Path $JavaBin "java.exe"

if (-not (Test-Path $Javac)) { throw "JBR javac not found at $Javac" }

$TempDir = Join-Path $env:TEMP ("OpenPixel_M6_Test_" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
    # ========================================================================
    # 1. Pure-Java & Android Client Tests (App/test_jvm)
    # ========================================================================
    Write-Host "=== [1/2] Compiling and running App/test_jvm suite ==="
    $JavaOut = Join-Path $TempDir "jvm_classes"
    New-Item -ItemType Directory -Force -Path $JavaOut | Out-Null

    $StubFiles = @(Get-ChildItem -Path (Join-Path $AppRoot "test_jvm\stubs") -Recurse -Filter "*.java" | ForEach-Object { $_.FullName })
    $QrFiles = @(Get-ChildItem -Path (Join-Path $AppRoot "app\src\main\java\com\openpixel\deck\qr") -Recurse -Filter "*.java" | ForEach-Object { $_.FullName })
    $NetFiles = @(
        (Join-Path $AppRoot "app\src\main\java\com\openpixel\deck\network\WakeOnLanSender.java"),
        (Join-Path $AppRoot "app\src\main\java\com\openpixel\deck\security\SecurePairingStore.java"),
        (Join-Path $AppRoot "app\src\main\java\com\openpixel\deck\security\PinnedDeckClient.java")
    )
    $TestFiles = @(Get-ChildItem -Path (Join-Path $AppRoot "test_jvm\src") -Recurse -Filter "*.java" | ForEach-Object { $_.FullName })

    $AllJava = $StubFiles + $QrFiles + $NetFiles + $TestFiles
    & $Javac --release 11 -d $JavaOut @AllJava
    if ($LASTEXITCODE -ne 0) { throw "Java test compilation failed" }

    & $Java -cp $JavaOut com.openpixel.deck.test.DeckJvmTestRunner $TempDir
    if ($LASTEXITCODE -ne 0) { throw "DeckJvmTestRunner failed" }

    # ========================================================================
    # 2. Compile the shared protocol harness, with temporary storage and loopback-only sockets.
    $ChecksProject = Join-Path $RepoRoot "tests\Checks\Checks.csproj"
    & dotnet run --project $ChecksProject -c Release -p:SkipRootRefresh=true
    if ($LASTEXITCODE -ne 0) { throw "PC Deck protocol tests failed" }

    Write-Host "ALL M6 DECK PROTOCOL TESTS PASSED!"
}
finally {
    Remove-Item -LiteralPath $TempDir -Recurse -Force -ErrorAction SilentlyContinue
}
