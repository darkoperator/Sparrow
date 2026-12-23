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

  # A missing drive and a quoted entry ahead of the copy must not end the search.
  set_val "Q:\nope;\"C:\Program Files\nope\";\"$(cygpath -w "$t1")\""
  out="$(helper_run -Action Others -Dir "$(cygpath -w "$t2")" -Name SparrowPathTest)"
  if [[ "${out,,}" == *"${want,,}"* ]]; then
    ok others_skips_bad_entries
  else
    fail others_skips_bad_entries "output was [$out]"
  fi
  rm -rf "$t1" "$t2"
}

macos_tests() {
  local post="$root/crates/sparrow-app/installer/macos/postinstall"
  local t; t="$(mktemp -d)"
  # A fake sparrow that records its arguments and exits with $FAKE_EXIT.
  cat > "$t/sparrow" <<'FAKE'
#!/bin/sh
echo "$*" >> "$REC"
exit "${FAKE_EXIT:-0}"
FAKE
  chmod +x "$t/sparrow"
  local out code me; me="${USER:-$(id -un)}"

  : > "$t/rec"
  out="$(REC="$t/rec" SPARROW_CONSOLE_USER="$me" SPARROW_CLI="$t/sparrow" "$post" x / / 2>&1)"; code=$?
  expect postinstall_runs_skills_install "$(head -1 "$t/rec")|$code" "skills install|0"
  if [ -s "$t/rec" ] && ! grep -q -- --force "$t/rec"; then ok postinstall_never_passes_force
  else fail postinstall_never_passes_force "args: [$(cat "$t/rec")]"; fi

  : > "$t/rec"
  out="$(FAKE_EXIT=3 REC="$t/rec" SPARROW_CONSOLE_USER="$me" SPARROW_CLI="$t/sparrow" "$post" x / / 2>&1)"; code=$?
  case "$out" in
    *"sparrow skills install"*) expect postinstall_skills_failure_is_not_fatal "$code" 0 ;;
    *) fail postinstall_skills_failure_is_not_fatal "output was [$out]" ;;
  esac

  : > "$t/rec"
  out="$(REC="$t/rec" SPARROW_CONSOLE_USER=loginwindow SPARROW_CLI="$t/sparrow" "$post" x / / 2>&1)"; code=$?
  expect postinstall_without_console_user_exits_zero "$code|$(cat "$t/rec")" "0|"

  # During Setup Assistant (and device-management enrollment) the console belongs to _mbsetupuser, not a person.
  : > "$t/rec"
  out="$(REC="$t/rec" SPARROW_CONSOLE_USER=_mbsetupuser SPARROW_CLI="$t/sparrow" "$post" x / / 2>&1)"; code=$?
  expect postinstall_skips_setup_assistant_user "$code|$(cat "$t/rec")" "0|"

  # A login shell whose profile waits on input must not hang the install: postinstall gives it no stdin.
  # perl's alarm is the time limit: macOS has no timeout command.
  printf '#!/bin/sh
read -r line
' > "$t/shell"; chmod +x "$t/shell"
  : > "$t/rec"
  if REC="$t/rec" SPARROW_CONSOLE_USER="$me" SPARROW_CLI="$t/sparrow" SPARROW_LOGIN_SHELL="$t/shell" perl -e 'alarm shift; exec @ARGV' 10 "$post" x / / >/dev/null 2>&1 < <(sleep 30); then ok postinstall_login_shell_gets_no_stdin
  else fail postinstall_login_shell_gets_no_stdin "timed out or failed"; fi
  rm -rf "$t"
}

case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) windows_tests ;;
  Darwin) macos_tests ;;
  *) echo "skip: no installer tests for $(uname -s)" ;;
esac
exit $failed
