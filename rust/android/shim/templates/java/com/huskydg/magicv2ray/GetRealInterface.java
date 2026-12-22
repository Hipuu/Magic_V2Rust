package com.huskydg.magicv2ray;

import android.annotation.SuppressLint;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;

/**
 * Root mode, upstream "Auto": prints the interface of the physical (non-VPN) network that Xray
 * should be pinned to, or an empty line when there is none.
 *
 *   CLASSPATH=<app.apk> app_process /system/bin com.huskydg.magicv2ray.GetRealInterface
 *
 * Kept as a framework adapter template (like the Hotspot* classes): it only collects the
 * ConnectivityManager state and applies the same scoring as the Rust port
 * (`mv2r_android::get_real_interface`).
 */
public final class GetRealInterface {

    private GetRealInterface() {
    }

    /** Higher is better; -1 = not usable (VPN, IMS/MMS without INTERNET, no interface). */
    private static int score(ConnectivityManager cm, Network n, Network active) {
        NetworkCapabilities c = cm.getNetworkCapabilities(n);
        LinkProperties lp = cm.getLinkProperties(n);
        if (c == null || lp == null || lp.getInterfaceName() == null
                || c.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
                || !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                || !c.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)) return -1;
        int s = 0;
        if (c.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) s += 100;
        if (n.equals(active)) s += 50;
        if (c.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) s += 30;
        else if (c.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) s += 20;
        else if (c.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) s += 10;
        return s;
    }

    static String find(Context ctx) {
        ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) return "";
        Network active = cm.getActiveNetwork();
        String best = "";
        int bestScore = -1;
        for (Network n : cm.getAllNetworks()) {
            int s = score(cm, n, active);
            if (s > bestScore) {
                bestScore = s;
                best = cm.getLinkProperties(n).getInterfaceName();
            }
        }
        return best;
    }

    /** System context of a bare root app_process (same as DnsRefreshMain.systemContext). */
    @SuppressLint({"PrivateApi", "DiscouragedPrivateApi"})
    private static Context systemContext() throws ReflectiveOperationException {
        try {
            android.os.Looper.prepareMainLooper();
        } catch (IllegalStateException alreadyPrepared) {
            // fine
        }
        Class<?> at = Class.forName("android.app.ActivityThread");
        Object systemMain = at.getMethod("systemMain").invoke(null);
        return (Context) at.getMethod("getSystemContext").invoke(systemMain);
    }

    public static void main(String[] args) {
        int rc = 0;
        try {
            System.out.println(find(systemContext()));
        } catch (Throwable t) {
            System.err.println(t);
            rc = 1;
        }
        System.out.flush();
        System.exit(rc);
    }
}
