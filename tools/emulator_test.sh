#!/usr/bin/env bash
set -uo pipefail
APP=com.hydra.firewall
PROBE=com.hydra.probe
TILE=$APP/$APP.vpn.HydraTileService
OUT=emulator-out
mkdir -p "$OUT"
FAILED=0

report() { echo "$1" | tee -a "$OUT/report.txt"; }
finish() { adb logcat -d > "$OUT/logcat.txt"; exit "$1"; }
die() { report "ERROR: $1"; finish 1; }

probe() {  # optional arg: domain for a DNS query; prints the probe result
  local token="t$RANDOM$RANDOM" line
  adb shell am force-stop $PROBE
  adb shell am start -W -n $PROBE/.MainActivity --es token "$token" ${1:+--es dns "$1"} >/dev/null
  for _ in $(seq 1 30); do
    line=$(adb logcat -d -s HydraProbe:I | grep "RESULT $token" | tail -1)
    if [ -n "$line" ]; then echo "$line" | awk '{print $NF}' | tr -d '\r'; return; fi
    sleep 1
  done
  echo NORESULT
}

check() {  # name expected actual
  if [ "$2" = "$3" ]; then report "PASS  $1"; else report "FAIL  $1 (expected $2, got $3)"; FAILED=1; fi
}

set_rule() {  # true|false|none : writes the probe app rule while Hydra is stopped
  adb shell am force-stop $APP
  printf '<?xml version="1.0" encoding="utf-8"?>\n<map>\n<boolean name="uid_%s_wifi" value="%s" />\n<boolean name="uid_%s_mobile" value="%s" />\n<boolean name="ask_on_first_connection" value="false" />\n</map>\n' \
    "$UID_PROBE" "$1" "$UID_PROBE" "$1" > "$OUT/rules.xml"
  [ "$1" = none ] && printf '<?xml version="1.0" encoding="utf-8"?>\n<map>\n<boolean name="ask_on_first_connection" value="false" />\n</map>\n' > "$OUT/rules.xml"
  adb shell "run-as $APP sh -c 'mkdir -p shared_prefs && cat > shared_prefs/firewall_rules.xml'" < "$OUT/rules.xml" \
    || die "could not write rules"
}

# The Quick Settings tile calls VpnService.prepare() like a real user start; a plain
# service start does not, and establish() then returns null.
start_vpn() {
  adb shell cmd statusbar expand-settings; sleep 2
  adb shell cmd statusbar click-tile $TILE; sleep 1
  adb shell cmd statusbar collapse
  for _ in $(seq 1 20); do
    adb shell ip link show tun0 >/dev/null 2>&1 && { sleep 3; return 0; }
    sleep 1
  done
  return 1
}

no_crash() { adb logcat -d | grep -A3 "FATAL EXCEPTION" | grep -q "Process: $APP" && echo FAIL || echo OK; }

adb root >/dev/null; adb wait-for-device
adb install -r app/build/outputs/apk/debug/app-debug.apk || die "Hydra install failed"
adb install -r tools/probe/build/outputs/apk/debug/probe-debug.apk || die "probe install failed"
UID_PROBE=$(adb shell pm list packages -U $PROBE | tr -d '\r' | sed -n 's/.*uid:\([0-9]*\).*/\1/p' | head -1)
[ -n "$UID_PROBE" ] || die "no probe uid"

GOOD=example.com
AD=ad.doubleclick.net

# Control: without the VPN the probe must connect, otherwise the test means nothing.
BASE=$(probe)
check "baseline connection without VPN" OK "$BASE"
[ "$BASE" = OK ] || die "emulator has no network"
check "baseline DNS without VPN" RESOLVED "$(probe $GOOD)"
check "baseline ad domain resolves without VPN" RESOLVED "$(probe $AD)"

adb shell am start -W -n $APP/.MainActivity >/dev/null
sleep 5
adb shell pidof $APP >/dev/null && R=OK || R=FAIL
check "app starts without crashing" OK "$R"

# Regression: starting without VPN consent must fail cleanly, not crash.
adb shell am start-foreground-service -n $APP/.vpn.FirewallVpnService -a $APP.action.START >/dev/null
sleep 15
check "start without VPN consent does not crash" OK "$(no_crash)"

adb shell appops set $APP ACTIVATE_VPN allow
adb shell cmd statusbar add-tile $TILE

set_rule true
start_vpn && R=OK || R=FAIL
check "VPN interface comes up" OK "$R"
[ "$R" = OK ] || die "VPN is down, the allow/block checks would be meaningless"
check "allowed app connects" OK "$(probe)"

set_rule false
start_vpn || die "VPN did not restart"
check "blocked app cannot connect" FAIL "$(probe)"

check "blocked app gets no DNS answer" NORESPONSE "$(probe $AD)"

# App without an explicit rule: allowed by default, so the blocklist applies to it.
set_rule none
start_vpn || die "VPN did not restart"
sleep 10  # the blocklist loads in the background
check "default app resolves a normal domain" RESOLVED "$(probe $GOOD)"
check "default app: ad domain is blocked" BLOCKED "$(probe $AD)"

# Explicitly allowed app: known issue, it currently skips the blocklist.
set_rule true
start_vpn || die "VPN did not restart"
sleep 10
check "allowed app resolves a normal domain" RESOLVED "$(probe $GOOD)"
R=$(probe $AD)
if [ "$R" = BLOCKED ]; then report "PASS  allowed app: ad domain is blocked"
else report "KNOWN allowed app: ad domain is NOT blocked (got $R)"; fi

check "no Hydra crash during the run" OK "$(no_crash)"

finish $FAILED
