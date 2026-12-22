#!/usr/bin/env bash
# Tests for the installer helper scripts: the Windows PATH helper (crates/sparrow-app/installer/windows/sparrow-path.ps1)
# when run from Git Bash on Windows, and the macOS postinstall (crates/sparrow-app/installer/macos/postinstall) on a Mac.
#
#   scripts/test-installer-scripts.sh
#
# Prints "ok <name>" or "FAIL <name>: <why>" per test and exits non-zero if any failed. The Windows tests use the
# registry value HKCU\Environment\SparrowPathTest, never Path, and delete it when they finish.
set -uo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
failed=0
ok() { echo "ok $1"; }
fail() { echo "FAIL $1: $2"; failed=1; }
# expect NAME GOT WANT
expect() { if [ "$2" = "$3" ]; then ok "$1"; else fail "$1" "got [$2], want [$3]"; fi; }

windows_tests() {
  local helper
  helper="$(cygpath -w "$root/crates/sparrow-app/installer/windows/sparrow-path.ps1")"
  ps() { powershell.exe -NoProfile -NonInteractive -Command "$1" | tr -d '\r'; }
  set_val() { SP_VAL="$1" ps "New-ItemProperty -Path HKCU:\\Environment -Name SparrowPathTest -PropertyType ExpandString -Value \$env:SP_VAL -Force | Out-Null"; }
  del_val() { ps "Remove-ItemProperty -Path HKCU:\\Environment -Name SparrowPathTest -ErrorAction SilentlyContinue"; }
  get_val() { ps "(Get-Item HKCU:\\Environment).GetValue('SparrowPathTest', '<absent>', 'DoNotExpandEnvironmentNames')"; }
  get_kind() { ps "(Get-Item HKCU:\\Environment).GetValueKind('SparrowPathTest')"; }
  helper_run() { powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$helper" "$@" | tr -d '\r'; }
  trap 'del_val' EXIT

  del_val
  helper_run -Action Add -Dir 'C:\S' -Name SparrowPathTest >/dev/null
  expect add_creates_missing_value "$(get_val)" 'C:\S'

  set_val 'C:\a;C:\S\;c:\s'
  helper_run -Action Add -Dir 'C:\S' -Name SparrowPathTest >/dev/null
  helper_run -Action Add -Dir 'C:\S' -Name SparrowPathTest >/dev/null
  expect add_twice_keeps_one_entry_at_front "$(get_val)" 'C:\S;C:\a'

  set_val '%USERPROFILE%\bin;C:\a'
  helper_run -Action Add -Dir 'C:\S' -Name SparrowPathTest >/dev/null
  expect add_preserves_unexpanded_entries "$(get_val)|$(get_kind)" 'C:\S;%USERPROFILE%\bin;C:\a|ExpandString'

  local spaced='C:\Users\Carlos Perez\AppData\Local\Sparrow'
  set_val 'C:\a'
  helper_run -Action Add -Dir "$spaced" -Name SparrowPathTest >/dev/null
  local added; added="$(get_val)"
  helper_run -Action Remove -Dir "$spaced" -Name SparrowPathTest >/dev/null
  expect add_and_remove_dir_with_spaces "$added|$(get_val)" "$spaced;C:\\a|C:\\a"

  set_val 'C:\a'
  if helper_run -Action Remove -Dir 'C:\S' -Name SparrowPathTest >/dev/null; then
    expect remove_absent_is_ok "$(get_val)" 'C:\a'
  else
    fail remove_absent_is_ok "non-zero exit"
  fi

  local t1 t2 out
  t1="$(mktemp -d)"; t2="$(mktemp -d)"
  : > "$t1/sparrow.exe"
  out="$(PATH="$t1:$PATH" helper_run -Action Others -Dir "$(cygpath -w "$t2")" -Name SparrowPathTest)"
  local want; want="warning: another sparrow at $(cygpath -w "$t1")\\sparrow.exe"
  if [[ "${out,,}" == *"${want,,}"* ]]; then
    ok others_lists_other_copies
  else
    fail others_lists_other_copies "output was [$out]"
  fi
  rm -rf "$t1" "$t2"
}

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) windows_tests ;;
  Darwin) echo "skip: macOS tests not written yet" ;;
  *) echo "skip: no installer tests for $(uname -s)" ;;
esac
exit $failed
