<#
  The Windows installer's PATH helper (run by installer/windows/hooks.nsh).

    sparrow-path.ps1 -Action Add|Remove|Others -Dir <folder> [-Name <value under HKCU:\Environment>]

  Add     puts -Dir first on the user PATH, dropping any other entry for the same folder (case and a trailing "\"
          ignored), so a reinstall leaves exactly one.
  Remove  drops the entries for -Dir and nothing else.
  Others  prints "warning: another sparrow at <path>" for each sparrow.exe on the machine, user (-Name) or process PATH
          outside -Dir: an older hand-installed CLI found first would keep running instead of this one.

  The value is read and written raw, so entries such as %USERPROFILE%\bin stay unexpanded, and it stays REG_EXPAND_SZ.
  -Name exists for the tests (scripts/test-installer-scripts.sh); only "Path" broadcasts the change to running apps.
  Always exits 0: a PATH problem must not fail the install.
#>
param(
  [Parameter(Mandatory)][ValidateSet('Add', 'Remove', 'Others')][string]$Action,
  [Parameter(Mandatory)][string]$Dir,
  [string]$Name = 'Path'
)

function Get-Key([string]$p) { $p.Trim().TrimEnd('\').ToLowerInvariant() }

function Get-Entries {
  $key = Get-Item -Path 'HKCU:\Environment'
  $raw = $key.GetValue($Name, '', 'DoNotExpandEnvironmentNames')
  @($raw -split ';' | Where-Object { $_.Trim() -ne '' })
}

function Set-Entries([string[]]$entries) {
  New-ItemProperty -Path 'HKCU:\Environment' -Name $Name -PropertyType ExpandString `
    -Value ($entries -join ';') -Force | Out-Null
  if ($Name -eq 'Path') {
    # The value is saved by now. Telling running programs is a courtesy that Add-Type cannot do under a locked-down
    # PowerShell (Constrained Language Mode, AppLocker); new terminals read the new PATH either way.
    try {
      Add-Type -Namespace SparrowInstaller -Name Native -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam,
  uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);
'@
      $result = [UIntPtr]::Zero
      # HWND_BROADCAST, WM_SETTINGCHANGE, SMTO_ABORTIFHUNG, 5 s
      [void][SparrowInstaller.Native]::SendMessageTimeout([IntPtr]0xffff, 0x1A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result)
    } catch {
      Write-Output "sparrow-path: PATH saved; open a new terminal to use it"
    }
  }
}

$target = Get-Key $Dir
try {
  switch ($Action) {
    'Add' {
      $rest = @(Get-Entries | Where-Object { (Get-Key $_) -ne $target })
      Set-Entries (@($Dir) + $rest)
    }
    'Remove' {
      $all = @(Get-Entries)
      $rest = @($all | Where-Object { (Get-Key $_) -ne $target })
      if ($rest.Count -ne $all.Count) { Set-Entries $rest }
    }
    'Others' {
      # The user PATH comes from -Name, like Add and Remove. One unreadable entry (a quoted folder, a drive that is
      # not there) is skipped on its own, never the ones after it.
      $dirs = @(
        [Environment]::GetEnvironmentVariable('Path', 'Machine') -split ';'
        Get-Entries
        $env:Path -split ';'
      ) | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ -ne '' }
      $seen = @{}
      foreach ($d in $dirs) {
        try {
          $d = [Environment]::ExpandEnvironmentVariables($d)
          $k = Get-Key $d
          if ($k -eq $target -or $seen.ContainsKey($k)) { continue }
          $seen[$k] = $true
          $exe = [IO.Path]::Combine($d, 'sparrow.exe')
          if (Test-Path -LiteralPath $exe -PathType Leaf -ErrorAction Stop) { Write-Output "warning: another sparrow at $exe" }
        } catch { }
      }
    }
  }
} catch {
  Write-Output "sparrow-path: $Action failed: $($_.Exception.Message)"
}
exit 0
