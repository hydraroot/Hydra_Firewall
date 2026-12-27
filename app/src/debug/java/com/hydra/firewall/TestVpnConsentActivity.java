package com.hydra.firewall;

import android.app.Activity;
import android.net.VpnService;
import android.os.Bundle;
import android.util.Log;

/**
 * Debug-only test hook. With the ACTIVATE_VPN app-op already granted by adb, prepare()
 * returns null and registers Hydra as the prepared VPN app. It never shows a dialog.
 */
public class TestVpnConsentActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Log.i("HydraTest", "vpnPrepared=" + (VpnService.prepare(this) == null));
        finish();
    }
}
