package com.hydra.probe;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import java.io.ByteArrayOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;

/** Test-only app: opens one TCP connection or sends one DNS query from its own UID and logs the result. */
public class MainActivity extends Activity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        final String token = getIntent().getStringExtra("token");
        final String domain = getIntent().getStringExtra("dns");
        final String extra = getIntent().getStringExtra("server");
        final String server = extra == null ? "8.8.8.8" : extra;
        new Thread(() -> {
            String result = domain == null ? tcp() : dns(domain, server);
            Log.i("HydraProbe", "RESULT " + token + " " + result);
        }).start();
    }

    private String tcp() {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress("1.1.1.1", 443), 8000);
            return "OK";
        } catch (Exception e) {
            Log.i("HydraProbe", "error " + e);
            return "FAIL";
        }
    }

    /** Sends one raw A query over UDP from this app's own UID. */
    private String dns(String domain, String server) {
        try (DatagramSocket socket = new DatagramSocket()) {
            ByteArrayOutputStream query = new ByteArrayOutputStream();
            query.write(new byte[] {0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0});
            for (String label : domain.split("\\.")) {
                query.write(label.length());
                query.write(label.getBytes(StandardCharsets.US_ASCII));
            }
            query.write(new byte[] {0, 0, 1, 0, 1});
            byte[] data = query.toByteArray();
            socket.setSoTimeout(8000);
            socket.send(new DatagramPacket(data, data.length, InetAddress.getByName(server), 53));
            byte[] reply = new byte[1500];
            DatagramPacket packet = new DatagramPacket(reply, reply.length);
            socket.receive(packet);
            int length = packet.getLength();
            int rcode = reply[3] & 0x0F;
            int answers = ((reply[6] & 0xFF) << 8) | (reply[7] & 0xFF);
            if (rcode == 3) return "BLOCKED";
            if (rcode != 0 || answers == 0) return "OTHER";
            // Hydra's sinkhole answer ends in 0.0.0.0
            boolean zero = (reply[length - 1] | reply[length - 2] | reply[length - 3] | reply[length - 4]) == 0;
            return zero ? "BLOCKED" : "RESOLVED";
        } catch (SocketTimeoutException e) {
            return "NORESPONSE";
        } catch (Exception e) {
            Log.i("HydraProbe", "error " + e);
            return "ERROR";
        }
    }
}
