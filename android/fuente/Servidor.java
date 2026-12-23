package casa.atalaya;

import android.net.http.X509TrustManagerExtensions;
import android.os.Handler;
import android.os.Looper;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Date;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

/** Quién contesta en una dirección: su clave, y si su certificado vale para cualquier navegador. */
final class Servidor {
    private static final int PACIENCIA = 8000;
    private static final ExecutorService HILO = Executors.newCachedThreadPool();

    /** Lo que se ha visto al conectar. «contesta» solo se pide si la clave ya convence. */
    static final class Visto {
        String clave = "", corto = "";
        boolean publico, caducado, grafana;
        int veredicto = Reglas.SIN_RED;
    }

    interface Juez { int mira(Visto v); }
    interface Luego { void hecho(Visto v); }

    private Servidor() {}

    static void mirar(String casa, Juez juez, Luego luego) {
        Handler pantalla = new Handler(Looper.getMainLooper());
        HILO.execute(() -> {
            Visto v = new Visto();
            try {
                conectar(casa, juez, v);
            } catch (IOException | GeneralSecurityException | RuntimeException e) {
                if (v.veredicto == Reglas.BIEN) v.veredicto = Reglas.SIN_RED;
            }
            pantalla.post(() -> luego.hecho(v));
        });
    }

    static String clave(X509Certificate c) {
        try {
            return Reglas.base64(MessageDigest.getInstance("SHA-256").digest(c.getPublicKey().getEncoded()));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void conectar(String casa, Juez juez, Visto v) throws IOException, GeneralSecurityException {
        URI u = URI.create(casa);
        int puerto = u.getPort() < 0 ? 443 : u.getPort();
        // Se deja terminar el saludo para leer la clave; no se manda ni una letra hasta haberla juzgado.
        SSLContext c = SSLContext.getInstance("TLS");
        Mirilla mirilla = new Mirilla(u.getHost());
        c.init(null, new TrustManager[] {mirilla}, null);
        try (Socket hilo = new Socket()) {
            hilo.connect(new InetSocketAddress(u.getHost(), puerto), PACIENCIA);
            hilo.setSoTimeout(PACIENCIA);
            try (SSLSocket s = (SSLSocket) c.getSocketFactory().createSocket(hilo, u.getHost(), puerto, true)) {
                s.startHandshake();
                X509Certificate suyo = (X509Certificate) s.getSession().getPeerCertificates()[0];
                Date hoy = new Date();
                v.clave = clave(suyo);
                v.corto = Reglas.corto(MessageDigest.getInstance("SHA-256").digest(suyo.getPublicKey().getEncoded()));
                v.caducado = hoy.after(suyo.getNotAfter()) || hoy.before(suyo.getNotBefore());
                v.publico = mirilla.autoridad && HttpsURLConnection.getDefaultHostnameVerifier().verify(u.getHost(), s.getSession());
                v.veredicto = juez.mira(v);
                if (v.veredicto != Reglas.BIEN) return;
                s.getOutputStream().write(("GET /api/health HTTP/1.1\r\nHost: " + u.getAuthority() + "\r\nAccept: application/json\r\nConnection: close\r\n\r\n").getBytes("US-ASCII"));
                s.getOutputStream().flush();
                String dice = leer(s.getInputStream());
                String[] linea = dice.split(" ", 3);
                int codigo = linea.length > 1 && linea[1].matches("\\d{3}") ? Integer.parseInt(linea[1]) : 0;
                v.grafana = codigo == 200 && dice.replace(" ", "").contains("\"database\":\"ok\"");
                if (codigo >= 400) v.veredicto = codigo;
            }
        }
    }

    private static String leer(InputStream de) throws IOException {
        ByteArrayOutputStream todo = new ByteArrayOutputStream();
        byte[] trozo = new byte[2048];
        for (int n; todo.size() < 8192 && (n = de.read(trozo)) > 0; ) todo.write(trozo, 0, n);
        return todo.toString("UTF-8");
    }

    /** Apunta si el certificado lo firma una autoridad que este móvil conoce. No decide nada: decide Reglas. */
    private static final class Mirilla implements X509TrustManager {
        private final String servidor;
        boolean autoridad;

        Mirilla(String servidor) { this.servidor = servidor; }

        @Override public void checkServerTrusted(X509Certificate[] cadena, String tipo) {
            try {
                TrustManagerFactory f = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
                f.init((KeyStore) null);
                for (TrustManager t : f.getTrustManagers())
                    if (t instanceof X509TrustManager) {
                        new X509TrustManagerExtensions((X509TrustManager) t).checkServerTrusted(cadena, tipo, servidor);
                        autoridad = true;
                    }
            } catch (GeneralSecurityException | RuntimeException e) {
                autoridad = false;
            }
        }

        @Override public void checkClientTrusted(X509Certificate[] cadena, String tipo) throws CertificateException { throw new CertificateException(); }

        @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
    }
}
