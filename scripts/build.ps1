$ErrorActionPreference = 'Stop'

$projectRoot = Split-Path -Parent $PSScriptRoot
$python = Join-Path $projectRoot '.venv-build\Scripts\python.exe'

function Expand-ZipWithoutTopDirectory {
    param(
        [Parameter(Mandatory)] [string] $ArchivePath,
        [Parameter(Mandatory)] [string] $DestinationPath,
        [Parameter(Mandatory)] [string] $TopDirectory
    )

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Directory]::CreateDirectory($DestinationPath) | Out-Null
    $destinationRoot = [System.IO.Path]::GetFullPath($DestinationPath)
    $prefix = $TopDirectory.TrimEnd('/') + '/'
    $archive = [System.IO.Compression.ZipFile]::OpenRead($ArchivePath)
    try {
        foreach ($entry in $archive.Entries) {
            if (-not $entry.FullName.StartsWith($prefix, [StringComparison]::Ordinal)) { continue }
            $relativePath = $entry.FullName.Substring($prefix.Length)
            if (-not $relativePath -or $relativePath.EndsWith('/')) { continue }
            $targetPath = [System.IO.Path]::GetFullPath((Join-Path $destinationRoot $relativePath))
            if (-not $targetPath.StartsWith($destinationRoot + [System.IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Entrada insegura no arquivo Tcl/Tk: $($entry.FullName)"
            }
            [System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($targetPath)) | Out-Null
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $targetPath, $true)
        }
    } finally {
        $archive.Dispose()
    }
}

if (-not (Test-Path -LiteralPath $python)) {
    throw "Ambiente de build não encontrado: $python"
}

. (Join-Path $PSScriptRoot 'refresh_environment.ps1')
$env:PYTHONPATH = Join-Path $projectRoot 'src'

Push-Location $projectRoot
try {
    & $python -m compileall -q src tests launcher.py
    if ($LASTEXITCODE -ne 0) { throw "Compilação sintática falhou: $LASTEXITCODE" }

    & $python -m unittest discover -s tests -v
    if ($LASTEXITCODE -ne 0) { throw "Testes unitários falharam: $LASTEXITCODE" }

    & $python -m PyInstaller `
        --noconfirm `
        --clean `
        --windowed `
        --onedir `
        --name InfaCertManager `
        --paths (Join-Path $projectRoot 'src') `
        --add-data "$(Join-Path $projectRoot 'src\infa_cert_manager\assets');infa_cert_manager\assets" `
        launcher.py
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller falhou: $LASTEXITCODE" }

    # Python 3.14.7/Tk 9 distribui os scripts Tcl/Tk em arquivos zipfs.
    # PyInstaller 6.21 ainda procura os diretórios tradicionais, por isso
    # extraímos explicitamente os arquivos oficiais para os locais esperados.
    $pythonRoot = (& $python -c "import sys; print(sys.base_prefix)").Trim()
    $tclRoot = Join-Path $pythonRoot 'tcl'
    $tclArchive = @(Get-ChildItem -LiteralPath $tclRoot -File -Filter 'libtcl*.zip')
    $tkArchive = @(Get-ChildItem -LiteralPath $tclRoot -File -Filter 'libtk*.zip')
    if ($tclArchive.Count -ne 1 -or $tkArchive.Count -ne 1) {
        throw "Não foi possível identificar unicamente os arquivos Tcl/Tk em $tclRoot"
    }

    $distribution = Join-Path $projectRoot 'dist\InfaCertManager'
    $internal = Join-Path $distribution '_internal'
    Expand-ZipWithoutTopDirectory `
        -ArchivePath $tclArchive[0].FullName `
        -DestinationPath (Join-Path $internal '_tcl_data') `
        -TopDirectory 'tcl_library'
    Expand-ZipWithoutTopDirectory `
        -ArchivePath $tkArchive[0].FullName `
        -DestinationPath (Join-Path $internal '_tk_data') `
        -TopDirectory 'tk_library'

    $executable = Join-Path $distribution 'InfaCertManager.exe'
    $smokeTest = Start-Process -FilePath $executable -ArgumentList '--smoke-test' -PassThru -Wait -WindowStyle Hidden
    if ($smokeTest.ExitCode -ne 0) {
        throw "Autoteste do executável falhou: $($smokeTest.ExitCode)"
    }
} finally {
    Pop-Location
}
