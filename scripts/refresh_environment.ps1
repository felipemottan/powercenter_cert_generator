# Recarrega no processo atual as variáveis persistidas do Windows.
# Deve ser executado por dot-sourcing: . .\scripts\refresh_environment.ps1

$machineVariables = [Environment]::GetEnvironmentVariables('Machine')
$userVariables = [Environment]::GetEnvironmentVariables('User')

foreach ($entry in $machineVariables.GetEnumerator()) {
    if ($entry.Key -ine 'Path') {
        [Environment]::SetEnvironmentVariable(
            [string]$entry.Key,
            [Environment]::ExpandEnvironmentVariables([string]$entry.Value),
            'Process'
        )
    }
}

foreach ($entry in $userVariables.GetEnumerator()) {
    if ($entry.Key -ine 'Path') {
        [Environment]::SetEnvironmentVariable(
            [string]$entry.Key,
            [Environment]::ExpandEnvironmentVariables([string]$entry.Value),
            'Process'
        )
    }
}

$machinePath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$combinedPath = (($machinePath, $userPath) | Where-Object { $_ }) -join ';'
[Environment]::SetEnvironmentVariable(
    'Path',
    [Environment]::ExpandEnvironmentVariables($combinedPath),
    'Process'
)
