# Builds the Rust loader and drops the binary next to the MSVC one.
$ErrorActionPreference = 'Stop'

$cargo = 'C:\Users\chris\.cargo\bin\cargo.exe'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path

& $cargo build --release --manifest-path (Join-Path $root 'Cargo.toml')
if ($LASTEXITCODE -ne 0) {
    throw "cargo build failed with exit code $LASTEXITCODE"
}

$output = Join-Path (Split-Path -Parent $root) 'build'
New-Item -ItemType Directory -Force -Path $output | Out-Null

$binary = Join-Path $root 'target\release\zynxlc.exe'
Copy-Item $binary (Join-Path $output 'zynxlc.exe') -Force

Write-Host "Built $(Join-Path $output 'zynxlc.exe')"
