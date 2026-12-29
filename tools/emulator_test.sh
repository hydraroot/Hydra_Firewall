#!/usr/bin/env bash
set -uo pipefail
APP=com.hydra.firewall
PROBE=com.hydra.probe
OUT=emulator-out
mkdir -p "$OUT"
FAILED=0

report() { echo "$1" | tee -a "$OUT/report.txt"; }
finish() { adb logcat -d > "$OUT/logcat.txt"; exit "$1"; }
die() { report "ERROR: $1"; finish 1; }

probe() {  # optional arg: domain for a DNS query; prints the probe result
  local token="t$RANDOM$RANDOM" line
  adb shell am force-stop $PROBE
  adb shell am start -W -n $PROBE/.MainActivity --es token "$token" ${1:+--es dns "$1"} ${2:+--es server "$2"} >/dev/null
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

vpn_count() { adb logcat -d -s Vpn:I | grep -c "Established by $APP"; }
VPNS_BEFORE=0

set_rule() {  # true|false|none : writes the probe app rule while Hydra is stopped
  adb shell am force-stop $APP
  printf '<?xml version="1.0" encoding="utf-8"?>\n<map>\n<boolean name="uid_%s_wifi" value="%s" />\n<boolean name="uid_%s_mobile" value="%s" />\n<boolean name="ask_on_first_connection" value="false" />\n</map>\n' \
    "$UID_PROBE" "$1" "$UID_PROBE" "$1" > "$OUT/rules.xml"
  [ "$1" = none ] && printf '<?xml version="1.0" encoding="utf-8"?>\n<map>\n<boolean name="ask_on_first_connection" value="false" />\n</map>\n' > "$OUT/rules.xml"
  adb shell "run-as $APP sh -c 'mkdir -p shared_prefs && cat > shared_prefs/firewall_rules.xml'" < "$OUT/rules.xml" \
    || die "could not write rules"
  # START_STICKY may have restarted Hydra before the rules were written: stop it again,
  # and remember how many VPNs existed so start_vpn waits for a NEW one.
  VPNS_BEFORE=$(vpn_count)
  adb shell am force-stop $APP
}

# establish() only works after the app itself has called VpnService.prepare(); a debug-only
# activity does that once, then the service is started directly (no flaky UI clicks).
start_vpn() {
  adb shell am start-foreground-service -n $APP/.vpn.FirewallVpnService -a $APP.action.START >/dev/null
  for _ in $(seq 1 40); do
    # tun0 alone is not enough: the previous interface can linger for a moment.
    [ "$(vpn_count)" -gt "$VPNS_BEFORE" ] && adb shell ip link show tun0 >/dev/null 2>&1 && { sleep 3; return 0; }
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
# The emulator's network can take a while after boot: wait for it (up to ~3 minutes).
for attempt in $(seq 1 12); do
  BASE=$(probe)
  [ "$BASE" = OK ] && break
  echo "no network yet (attempt $attempt)"
  sleep 10
done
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
adb shell am start -W -n $APP/.TestVpnConsentActivity >/dev/null
sleep 2

set_rule true
start_vpn && R=OK || R=FAIL
check "VPN interface comes up" OK "$R"
[ "$R" = OK ] || die "VPN is down, the allow/block checks would be meaningless"
# Retry, but record it: a first failure that heals points to start-up latency, not a block.
for attempt in 1 2 3 4; do
  R=$(probe)
  [ "$R" = OK ] && break
  report "NOTE  allowed app attempt $attempt after VPN start: $R"
  sleep 10
done
check "allowed app connects" OK "$R"

set_rule false
start_vpn || die "VPN did not restart"
check "blocked app cannot connect" FAIL "$(probe)"

check "blocked app gets no DNS answer" NORESPONSE "$(probe $AD)"

# Allowed app: gets connectivity, but the blocklist still applies.
set_rule true
start_vpn || die "VPN did not restart"
sleep 10  # the blocklist loads in the background
check "allowed app resolves a normal domain" RESOLVED "$(probe $GOOD)"
check "allowed app: ad domain is blocked" BLOCKED "$(probe $AD)"

# IPv6: DNS over an IPv6 resolver. Blocked answers are built by Hydra, so no IPv6 uplink is needed.
V6=2001:4860:4860::8888
adb shell "run-as $APP sh -c 'mkdir -p files && touch files/test_force_ipv6'" || die "could not enable IPv6 test mode"
set_rule true
start_vpn || die "VPN did not restart for IPv6"
sleep 10
check "IPv6: allowed app, ad domain is blocked" BLOCKED "$(probe $AD $V6)"
check "IPv6: allowed app resolves a normal domain" RESOLVED "$(probe $GOOD $V6)"
set_rule false
start_vpn || die "VPN did not restart for IPv6"
check "IPv6: blocked app gets no DNS answer" NORESPONSE "$(probe $AD $V6)"

check "no Hydra crash during the run" OK "$(no_crash)"

finish $FAILED
