package com.hydra.probe;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import java.net.InetSocketAddress;
import java.net.Socket;

/** Test-only app: opens one TCP connection from its own UID and logs the result. */
public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        final String token = getIntent().getStringExtra("token");
        new Thread(() -> {
            String result = "FAIL";
            try (Socket socket = new Socket()) {
                socket.connect(new InetSocketAddress("1.1.1.1", 443), 8000);
                result = "OK";
            } catch (Exception e) {
                Log.i("HydraProbe", "error " + e);
            }
            Log.i("HydraProbe", "RESULT " + token + " " + result);
        }).start();
    }
}
